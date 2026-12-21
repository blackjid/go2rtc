package dahua

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AlexxIT/go2rtc/internal/api"
	"github.com/AlexxIT/go2rtc/internal/app"
	"github.com/AlexxIT/go2rtc/internal/streams"
	"github.com/AlexxIT/go2rtc/pkg/core"
	"github.com/AlexxIT/go2rtc/pkg/dahua"
	"github.com/AlexxIT/go2rtc/pkg/rtsp"
	"github.com/rs/zerolog"
)

// negotiateLockTimeout bounds how long dahuaDial waits behind other streams
// for the per-client negotiate lock. Each negotiation is a BIND (one, 2s)
// plus a DESCRIBE (15s), so a full tunnel can legitimately queue for a while;
// past this we would rather fail and let the caller retry than hang a stream.
const negotiateLockTimeout = 90 * time.Second

// dialBudget bounds a whole dahuaHandler call, across its attempts. The
// caller holds the stream's producer lock on the first dial (not on a
// reconnect), so stopping the stream waits on it too.
const dialBudget = 2 * time.Minute

// negotiateHoldGrace is how long a dialed producer keeps the negotiate lock
// waiting for its SETUPs. go2rtc dials every source of a stream before
// starting any, so a second dahua:// source for the same device in one
// stream is dialed by the goroutine that holds the lock for the first; held
// until Start, the lock would block that goroutine against itself.
const negotiateHoldGrace = 2 * time.Second

// rtspCmdTimeout applies to RTSP command exchanges over the tunnel. The
// package default (5s) is tuned for LAN cameras and is too tight for an NVR
// answering DESCRIBE over a WAN UDP hole punch.
const rtspCmdTimeout = 15 * time.Second

var log zerolog.Logger
var sessions *dahua.SessionManager
var defaultMaxRealms int

// defaultSettle paces realm setup against the device. Zero leaves the
// library's default; raise it when a device stalls with several streams
// coming up at once, which is what a burst of realm setups does to it.
var defaultSettle time.Duration

// producer keeps Dahua-specific lifecycle and negotiation rules out of the
// shared RTSP package. The initial lock stays held through all SETUP requests;
// later GetTrack calls serialize any RTSP reconnect and its restored SETUPs.
type producer struct {
	*rtsp.Conn

	client        *dahua.Client
	serial        string
	negotiateMu   sync.Mutex
	negotiateHeld bool
	holdTimer     *time.Timer // releases the lock if SETUPs stop coming
	releaseOnce   sync.Once
}

func (p *producer) finishNegotiateLocked() {
	if !p.negotiateHeld {
		return
	}
	if p.holdTimer != nil {
		p.holdTimer.Stop()
	}
	p.client.DoneNegotiate()
	p.client.UnlockNegotiate()
	p.negotiateHeld = false
}

func (p *producer) finishNegotiate() {
	p.negotiateMu.Lock()
	p.finishNegotiateLocked()
	p.negotiateMu.Unlock()
}

// lockNegotiate takes the negotiate lock for one track change, or keeps the
// initial one. The caller must hold negotiateMu, and call done afterwards.
//
// The initial lock is acquired by dahuaDial before DESCRIBE and remains held
// until Start, or until no SETUP has come for negotiateHoldGrace. Once
// released, a track change may open a new RTSP session, so each call takes the
// lock for its full Dial/DESCRIBE/SETUP.
func (p *producer) lockNegotiate() (done func(), err error) {
	if p.negotiateHeld {
		p.holdTimer.Stop()
		return func() { p.holdTimer.Reset(negotiateHoldGrace) }, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), negotiateLockTimeout)
	defer cancel()
	if err = p.client.LockNegotiate(ctx); err != nil {
		return nil, fmt.Errorf("negotiate lock: %w", err)
	}
	p.negotiateHeld = true
	p.client.WaitSettle()
	return p.finishNegotiateLocked, nil
}

func (p *producer) GetTrack(media *core.Media, codec *core.Codec) (*core.Receiver, error) {
	p.negotiateMu.Lock()
	defer p.negotiateMu.Unlock()

	done, err := p.lockNegotiate()
	if err != nil {
		return nil, err
	}
	defer done()

	return p.Conn.GetTrack(media, codec)
}

// AddTrack sends audio to the device. On a playing stream it opens a second
// RTSP session, and so a second realm, to leave the video alone.
func (p *producer) AddTrack(media *core.Media, codec *core.Codec, track *core.Receiver) error {
	p.negotiateMu.Lock()
	defer p.negotiateMu.Unlock()

	done, err := p.lockNegotiate()
	if err != nil {
		return err
	}
	defer done()

	return p.Conn.AddTrack(media, codec, track)
}

func (p *producer) Start() error {
	p.finishNegotiate()
	return p.Conn.Start()
}

func (p *producer) Stop() error {
	p.finishNegotiate()
	err := p.Conn.Stop()
	// The slot is owned until the final Stop, not until a realm closes, so an
	// RTSP reconnect cannot briefly expose it to another producer.
	p.releaseOnce.Do(func() {
		log.Debug().Str("serial", p.serial).Msg("[dahua] RTSP realm closed")
		sessions.Release(p.serial, p.client)
	})
	return err
}

func Init() {
	var cfg struct {
		Mod struct {
			MaxRealms       int           `yaml:"max_realms"`
			NegotiateSettle time.Duration `yaml:"negotiate_settle"`
		} `yaml:"dahua"`
	}
	app.LoadConfig(&cfg)

	log = app.GetLogger("dahua")
	sessions = dahua.NewSessionManager()
	defaultMaxRealms = cfg.Mod.MaxRealms
	defaultSettle = cfg.Mod.NegotiateSettle

	streams.HandleFunc("dahua", dahuaHandler)
	app.OnShutdown(shutdown)

	api.HandleFunc("api/dahua", apiDahua)
}

// shutdown closes all active P2P sessions, notifying devices of disconnection,
// so devices can free the P2P session at once instead of waiting for the
// heartbeat timeout.
func shutdown() {
	if sessions != nil {
		log.Debug().Msg("[dahua] shutting down P2P sessions")
		sessions.CloseAll()
	}
}

func dahuaHandler(rawURL string) (core.Producer, error) {
	// Parse dahua://user:pass@SERIAL?channel=1&subtype=0#keyframe=play
	rawURL, rawOptions, _ := strings.Cut(rawURL, "#")
	opts, err := parseOptions(rawOptions)
	if err != nil {
		return nil, err
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid dahua URL: %w", err)
	}

	serial := u.Hostname()
	if serial == "" {
		return nil, fmt.Errorf("missing serial number in dahua URL")
	}

	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}

	query := u.Query()
	channel := query.Get("channel")
	if channel == "" {
		channel = "1"
	}
	subtype := query.Get("subtype")
	if subtype == "" {
		subtype = "0"
	}

	var p2pPort int
	if s := query.Get("p2p_port"); s != "" {
		if p2pPort, err = strconv.Atoi(s); err != nil || p2pPort < 1 || p2pPort > 65535 {
			return nil, fmt.Errorf("invalid p2p_port %q", s)
		}
	}

	maxRealms := defaultMaxRealms
	if s := query.Get("max_realms"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			return nil, fmt.Errorf("invalid max_realms %q", s)
		}
		maxRealms = n
	}

	settle, err := parseNegotiateSettle(query.Get("negotiate_settle"))
	if err != nil {
		return nil, err
	}

	log.Info().Str("serial", serial).Str("channel", channel).Str("subtype", subtype).
		Int("p2p_port", p2pPort).Int("max_realms", maxRealms).
		Dur("negotiate_settle", settle).Msg("[dahua] connecting via P2P")

	// Each attempt already burns its own internal retries (3 direct-handshake
	// attempts); these outer attempts exist to cover a tunnel that died and
	// has to be rebuilt from scratch. 2s is enough breathing room for the
	// device without exceeding HA's stream timeout.
	const maxAttempts = 4
	const backoff = 2 * time.Second

	ctx, cancel := context.WithTimeout(context.Background(), dialBudget)
	defer cancel()

	var lastErr error
	for i := 0; i < maxAttempts; i++ {
		conn, err := dahuaDial(ctx, serial, user, pass, channel, subtype, p2pPort, maxRealms, settle, opts)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if i == maxAttempts-1 {
			break
		}
		// A retired tunnel is not a failure: the next Acquire simply builds a
		// fresh one, so there is nothing to back off from.
		if errors.Is(err, dahua.ErrTunnelRetired) {
			log.Debug().Int("attempt", i+1).Str("serial", serial).
				Msg("[dahua] tunnel retired, retrying on a fresh tunnel")
			continue
		}
		if ctx.Err() != nil {
			break
		}
		log.Warn().Err(err).Int("attempt", i+1).Int("max", maxAttempts).
			Str("serial", serial).Msg("[dahua] connection failed, retrying")
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
	}
	log.Error().Err(lastErr).Str("serial", serial).Msg("[dahua] all connection attempts failed")
	return nil, lastErr
}

// options are the RTSP options after # in the source, as in rtsp:// sources.
type options struct {
	keyframe    string
	backchannel bool // two-way audio
}

func parseOptions(raw string) (opts options, err error) {
	query := streams.ParseQuery(raw)

	// Off unless asked for, unlike rtsp://: it changes the requests of the
	// video session too, and takes a realm while someone is talking.
	opts.backchannel = query.Get("backchannel") == "1"

	switch opts.keyframe = query.Get("keyframe"); opts.keyframe {
	case "", rtsp.KeyframeNone, rtsp.KeyframePLAY:
	default:
		// resetup and replay open a realm for every request, outside the
		// negotiate lock
		return opts, fmt.Errorf("unsupported keyframe %q", opts.keyframe)
	}

	return opts, nil
}

// parseNegotiateSettle resolves the per-stream pacing override, falling back
// to the module default. An explicit zero hands the decision to the library.
func parseNegotiateSettle(s string) (time.Duration, error) {
	if s == "" {
		return defaultSettle, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid negotiate_settle %q", s)
	}
	return d, nil
}

func dahuaDial(parent context.Context, serial, user, pass, channel, subtype string, p2pPort, maxRealms int, settle time.Duration, opts options) (core.Producer, error) {
	client, err := sessions.Acquire(dahua.Config{
		Serial:          serial,
		Username:        user,
		Password:        pass,
		P2PPort:         p2pPort,
		MaxRealms:       maxRealms,
		NegotiateSettle: settle,
		// pkg/dahua owns no logger; wire its hooks to ours.
		Trace: func(format string, v ...any) { log.Debug().Msgf("[dahua] "+format, v...) },
		Error: func(format string, v ...any) { log.Warn().Msgf("[dahua] "+format, v...) },
	})
	if err != nil {
		return nil, fmt.Errorf("P2P handshake failed: %w", err)
	}

	// Serialize RTSP negotiation: the device can't reliably handle
	// concurrent OPTIONS/DESCRIBE/SETUP through the PTCP tunnel.
	ctx, cancel := context.WithTimeout(parent, negotiateLockTimeout)
	defer cancel()
	if err := client.LockNegotiate(ctx); err != nil {
		sessions.Release(serial, client)
		return nil, fmt.Errorf("negotiate lock: %w", err)
	}

	client.WaitSettle()
	finishNegotiate := func() {
		client.DoneNegotiate()
		client.UnlockNegotiate()
	}

	// dialRealm opens a realm on the shared tunnel. rtsp calls it on every
	// Dial, so a Reconnect (a second consumer asking for a media after PLAY)
	// gets a fresh realm instead of the dead one it just closed.
	dialRealm := func() (net.Conn, error) {
		return client.Dial(client.RTSPPort())
	}

	query := url.Values{"channel": {channel}, "subtype": {subtype}}
	if opts.backchannel {
		// makes Dahua devices offer several codecs for the incoming audio
		query.Set("unicast", "true")
		query.Set("proto", "Onvif")
	}

	rtspURL := (&url.URL{
		Scheme:   "rtsp",
		User:     url.UserPassword(user, pass),
		Host:     "tunnel", // placeholder: the dialer decides the transport
		Path:     "/cam/realmonitor",
		RawQuery: query.Encode(),
	}).String()

	log.Debug().Str("serial", serial).Str("channel", channel).Str("subtype", subtype).
		Msg("[dahua] starting RTSP over P2P tunnel")

	conn := rtsp.NewClientWithDialer(rtspURL, dialRealm)
	conn.UserAgent = app.UserAgent
	conn.Timeout = 15 * time.Second
	conn.CmdTimeout = rtspCmdTimeout
	conn.Keyframe = opts.keyframe
	conn.Backchannel = opts.backchannel
	conn.Listen(func(msg any) {
		if s, ok := msg.(string); ok {
			log.Debug().Str("serial", serial).Str("channel", channel).Msgf("[dahua] %s", s)
		}
	})

	if err := conn.Dial(); err != nil {
		finishNegotiate()
		sessions.Release(serial, client)
		return nil, fmt.Errorf("tunnel dial failed: %w", err)
	}

	describeStart := time.Now()
	if err := conn.Describe(); err != nil {
		log.Debug().Err(err).Str("serial", serial).Dur("elapsed", time.Since(describeStart)).
			Msg("[dahua] RTSP DESCRIBE failed")
		_ = conn.Close()
		finishNegotiate()
		sessions.Release(serial, client)
		return nil, fmt.Errorf("RTSP describe failed: %w", err)
	}
	log.Debug().Str("serial", serial).Dur("elapsed", time.Since(describeStart)).
		Msg("[dahua] RTSP DESCRIBE ok")

	p := &producer{
		Conn:          conn,
		client:        client,
		serial:        serial,
		negotiateHeld: true,
	}
	// Under negotiateMu so the timer's finishNegotiate sees holdTimer set.
	p.negotiateMu.Lock()
	p.holdTimer = time.AfterFunc(negotiateHoldGrace, p.finishNegotiate)
	p.negotiateMu.Unlock()
	return p, nil
}

func apiDahua(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	serial := query.Get("serial")
	if serial == "" {
		http.Error(w, "serial parameter required", http.StatusBadRequest)
		return
	}

	user := query.Get("username")
	pass := query.Get("password")

	numChannels := 1
	if s := query.Get("channels"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 64 {
			http.Error(w, "invalid channels parameter", http.StatusBadRequest)
			return
		}
		numChannels = n
	}

	// Credentials go through url.UserPassword so a password containing
	// @ : / ? or # still yields a URL that parses back to the same value.
	userinfo := url.UserPassword(user, pass).String()

	var items []*api.Source
	for ch := 1; ch <= numChannels; ch++ {
		for _, st := range []struct {
			name    string
			subtype int
		}{{"Main Stream", 0}, {"Sub Stream", 1}} {
			items = append(items, &api.Source{
				Name: fmt.Sprintf("Channel %d - %s", ch, st.name),
				Info: fmt.Sprintf("serial=%s channel=%d subtype=%d", serial, ch, st.subtype),
				URL: fmt.Sprintf("dahua://%s@%s?channel=%d&subtype=%d",
					userinfo, url.QueryEscape(serial), ch, st.subtype),
			})
		}
	}

	api.ResponseSources(w, items)
}

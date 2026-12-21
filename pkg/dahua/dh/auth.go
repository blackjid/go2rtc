package dh

import (
	"crypto/sha1"
	"fmt"
	"os"
	"time"
)

// deviceAuth signs the channel requests with the device login. A nil
// deviceAuth leaves them unsigned.
type deviceAuth struct {
	username string
	key      []byte
	// salt is empty on devices that publish none. Their login is signed with
	// the empty salt, and addresses are sent in plain text.
	salt     string
	clientID string
	// clockOffset is added to the local time, see Response.clockOffset
	clockOffset time.Duration
}

func newDeviceAuth(opts HandshakeOptions, salt string, clockOffset time.Duration) *deviceAuth {
	return &deviceAuth{
		username:    opts.DeviceUsername,
		key:         GetDeviceKey(opts.DeviceUsername, opts.DevicePassword, salt),
		salt:        salt,
		clientID:    clientID(opts.Serial),
		clockOffset: clockOffset,
	}
}

// salted reports whether the login has a per-device salt, which also means
// encrypted addresses and no sign from the relay agent.
func (a *deviceAuth) salted() bool {
	return a != nil && a.salt != ""
}

func (a *deviceAuth) sign(nonce uint32, payload string) string {
	return GetDeviceAuth(a.username, a.key, nonce, a.salt, payload, time.Now().Add(a.clockOffset))
}

// p2pChannelBody is the body of the p2p-channel request.
func (a *deviceAuth) p2pChannelBody(identify, localAddr string) (string, error) {
	const format = "<body>%s<Identify>%s</Identify>%s<LocalAddr>%s</LocalAddr><version>5.0.0</version>%s</body>"

	if a == nil {
		return fmt.Sprintf(format, "", identify, "<IpEncrpt>true</IpEncrpt>", localAddr, ""), nil
	}

	nonce := GetDeviceNonce()
	if !a.salted() {
		return fmt.Sprintf(format, a.sign(nonce, localAddr), identify, "<IpEncrpt>true</IpEncrpt>", localAddr, a.clientTag()), nil
	}

	encAddr, err := EncryptAddr(a.key, nonce, localAddr)
	if err != nil {
		return "", fmt.Errorf("failed to encrypt address: %w", err)
	}
	return fmt.Sprintf(format, a.sign(nonce, encAddr), identify, "<IpEncrptV2>true</IpEncrptV2>", encAddr, ""), nil
}

// relayChannelBody is the body of the relay-channel request. respNonce is the
// nonce of the p2p-channel response, which only a salted login reuses.
func (a *deviceAuth) relayChannelBody(agentAddr string, respNonce uint32) string {
	var auth string
	switch {
	case a.salted():
		auth = a.sign(respNonce, "")
	case a != nil:
		auth = a.sign(GetDeviceNonce(), "") + a.clientTag()
	}
	return fmt.Sprintf("<body>%s<agentAddr>%s</agentAddr></body>", auth, agentAddr)
}

func (a *deviceAuth) clientTag() string {
	return "<ClientId>" + a.clientID + "</ClientId>"
}

// clientID has the form of the DMSS install ID. It stays the same across
// restarts, so the device can tell a reconnect from a second client.
func clientID(serial string) string {
	host, _ := os.Hostname()
	h := sha1.Sum([]byte("go2rtc:" + host + ":" + serial))
	return fmt.Sprintf("%x-%x-%x-%x-%x:37777", h[:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

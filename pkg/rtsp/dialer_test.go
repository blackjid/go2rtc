package rtsp

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/core"
	"github.com/AlexxIT/go2rtc/pkg/tcp"
)

func TestClientDialerCalledForEveryDial(t *testing.T) {
	var calls int
	var peers []net.Conn
	client := NewClientWithDialer("rtsp://user:pass@tunnel/stream", func() (net.Conn, error) {
		calls++
		conn, peer := net.Pipe()
		peers = append(peers, peer)
		return conn, nil
	})
	t.Cleanup(func() {
		for _, peer := range peers {
			_ = peer.Close()
		}
	})

	for i := 1; i <= 2; i++ {
		if err := client.Dial(); err != nil {
			t.Fatalf("Dial %d: %v", i, err)
		}
		if calls != i {
			t.Fatalf("dialer calls after Dial %d = %d, want %d", i, calls, i)
		}
		_ = client.conn.Close()
	}
}

// The separate backchannel session must use the dialer too: the host in the uri
// is a placeholder and can't be reached.
func TestBackchannelUsesDialer(t *testing.T) {
	cam := newFakeCamera(t, -1)
	defer cam.ln.Close()

	client := NewClientWithDialer("rtsp://tunnel/stream", func() (net.Conn, error) {
		return net.Dial("tcp", cam.ln.Addr().String())
	})
	client.Backchannel = true
	if err := client.Dial(); err != nil {
		t.Fatal(err)
	}
	if err := client.Describe(); err != nil {
		t.Fatal(err)
	}

	var video, audio *core.Media
	for _, media := range client.Medias {
		if media.Direction == core.DirectionSendonly {
			audio = media
		} else {
			video = media
		}
	}
	if _, err := client.GetTrack(video, video.Codecs[0]); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- client.Start() }()
	waitPlayed(t, cam)

	mic := core.NewReceiver(nil, audio.Codecs[0])
	if err := client.AddTrack(audio, audio.Codecs[0], mic); err != nil {
		t.Fatal(err)
	}
	if got := waitPlayed(t, cam); got != 1 {
		t.Fatalf("backchannel PLAY in session %d, want 1", got)
	}
	waitBackchannelRTP(t, cam, mic, 1)

	_ = client.Stop()
	<-done
}

// A failed backchannel must leave the playing session alone.
func TestBackchannelDialErrorKeepsSession(t *testing.T) {
	cam := newFakeCamera(t, -1)
	defer cam.ln.Close()

	var retired bool
	client := NewClientWithDialer("rtsp://tunnel/stream", func() (net.Conn, error) {
		if retired {
			return nil, errors.New("tunnel retired")
		}
		return net.Dial("tcp", cam.ln.Addr().String())
	})
	client.Backchannel = true
	if err := client.Dial(); err != nil {
		t.Fatal(err)
	}
	if err := client.Describe(); err != nil {
		t.Fatal(err)
	}

	video, audio := client.Medias[0], client.Medias[1]
	if _, err := client.GetTrack(video, video.Codecs[0]); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- client.Start() }()
	waitPlayed(t, cam)

	retired = true
	mic := core.NewReceiver(nil, audio.Codecs[0])
	if err := client.AddTrack(audio, audio.Codecs[0], mic); err == nil {
		t.Fatal("AddTrack succeeded without a connection")
	}

	select {
	case err := <-done:
		t.Fatalf("playing session ended: %v", err)
	case <-time.After(200 * time.Millisecond):
	}

	_ = client.Stop()
	<-done
}

func TestClientCommandTimeout(t *testing.T) {
	conn := newDeadlineConn()
	client := NewClientWithDialer("rtsp://tunnel/stream", func() (net.Conn, error) {
		return conn, nil
	})
	client.CmdTimeout = 30 * time.Second

	if err := client.Dial(); err != nil {
		t.Fatal(err)
	}
	if err := client.WriteRequest(&tcp.Request{Method: MethodOptions, URL: client.URL}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReadResponse(); err != io.EOF {
		t.Fatalf("ReadResponse error = %v, want EOF", err)
	}

	if got := conn.writeDeadline.Sub(conn.writeDeadlineSet); got < client.CmdTimeout-time.Second || got > client.CmdTimeout {
		t.Fatalf("write timeout = %s, want approximately %s", got, client.CmdTimeout)
	}
	if got := conn.readDeadline.Sub(conn.readDeadlineSet); got < client.CmdTimeout-time.Second || got > client.CmdTimeout {
		t.Fatalf("read timeout = %s, want approximately %s", got, client.CmdTimeout)
	}
}

type deadlineConn struct {
	readDeadline     time.Time
	readDeadlineSet  time.Time
	writeDeadline    time.Time
	writeDeadlineSet time.Time
}

func newDeadlineConn() *deadlineConn { return &deadlineConn{} }

func (c *deadlineConn) Read([]byte) (int, error)    { return 0, io.EOF }
func (c *deadlineConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *deadlineConn) Close() error                { return nil }
func (c *deadlineConn) LocalAddr() net.Addr         { return pipeAddr("local") }
func (c *deadlineConn) RemoteAddr() net.Addr        { return pipeAddr("remote") }
func (c *deadlineConn) SetDeadline(t time.Time) error {
	c.readDeadlineSet = time.Now()
	c.readDeadline = t
	c.writeDeadlineSet = c.readDeadlineSet
	c.writeDeadline = t
	return nil
}
func (c *deadlineConn) SetReadDeadline(t time.Time) error {
	c.readDeadlineSet = time.Now()
	c.readDeadline = t
	return nil
}
func (c *deadlineConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadlineSet = time.Now()
	c.writeDeadline = t
	return nil
}

type pipeAddr string

func (a pipeAddr) Network() string { return "test" }
func (a pipeAddr) String() string  { return string(a) }

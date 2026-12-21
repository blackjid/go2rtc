package tunnel

import (
	"net"
	"testing"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/dahua/dh"
	"github.com/AlexxIT/go2rtc/pkg/dahua/ptcp"
)

// newPeerTunnel returns a tunnel with one realm, and the socket of its peer.
func newPeerTunnel(t *testing.T) (*Tunnel, *Conn, *net.UDPConn) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })

	client, err := dh.NewUDPClient(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if err = client.Connect("127.0.0.1", peer.LocalAddr().(*net.UDPAddr).Port); err != nil {
		t.Fatal(err)
	}

	tn := &Tunnel{
		client:  client,
		session: ptcp.NewSession(),
		done:    make(chan struct{}),
		realms:  make(map[uint32]*Conn),
		connCh:  make(map[uint32]chan bool),
		trace:   nopLog,
		errorf:  nopLog,
	}
	conn := newTestConn()
	conn.tunnel = tn
	conn.realmID = 7
	tn.realms[conn.realmID] = conn
	return tn, conn, peer
}

// A retransmission must carry the bytes given to Write, even when the caller
// has reused its buffer since, as the RTSP packet writer does.
func TestRetransmitAfterBufferReuse(t *testing.T) {
	tn, conn, peer := newPeerTunnel(t)

	buf := []byte("first")
	if _, err := conn.Write(buf); err != nil {
		t.Fatal(err)
	}
	copy(buf, "later")

	go tn.retransmitter()
	defer tn.Close()

	data := make([]byte, 2048)
	for i := range 2 { // the original and its retransmission
		_ = peer.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := peer.Read(data)
		if err != nil {
			t.Fatal(err)
		}
		packet, err := ptcp.ParsePacket(data[:n])
		if err != nil {
			t.Fatal(err)
		}
		if got := string(packet.Body.Data); got != "first" {
			t.Fatalf("send %d carries %q, want %q", i, got, "first")
		}
	}
}

// Close must interrupt a realm stuck in a write before it waits for an ACK that
// is queued behind that write.
func TestCloseWithBlockedWriterAndQueuedACK(t *testing.T) {
	tn, conn, _ := newPeerTunnel(t)

	// a write that ends only when its realm is closed
	if err := tn.acquireSendPermit(conn); err != nil {
		t.Fatal(err)
	}
	go func() {
		<-conn.closeCh
		tn.sendPermit <- struct{}{}
	}()

	acked := make(chan struct{})
	go func() {
		tn.flushACK()
		close(acked)
	}()
	for tn.ackMu.TryLock() { // until the ACK holds ackMu
		tn.ackMu.Unlock()
		time.Sleep(time.Millisecond)
	}

	closed := make(chan struct{})
	go func() {
		_ = tn.Close()
		close(closed)
	}()
	for name, ch := range map[string]chan struct{}{"Close": closed, "ACK": acked} {
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s is still blocked", name)
		}
	}
}

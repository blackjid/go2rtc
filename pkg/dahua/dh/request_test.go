package dh

import (
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"testing"
	"time"
)

var reCSeq = regexp.MustCompile(`CSeq: (\d+)`)

// newCloud starts a UDP server that calls answer with the number of each
// request it gets, from 1, and its CSeq. It returns a client connected to it.
func newCloud(t *testing.T, answer func(n int, cseq string) []string) *UDPClient {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })

	go func() {
		buf := make([]byte, 2048)
		for n := 1; ; n++ {
			size, addr, err := server.ReadFromUDP(buf)
			if err != nil {
				return
			}
			cseq := reCSeq.FindStringSubmatch(string(buf[:size]))[1]
			for _, res := range answer(n, cseq) {
				_, _ = server.WriteToUDP([]byte(res), addr)
			}
		}
	}()

	client, err := NewUDPClient(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if err = client.Connect("127.0.0.1", server.LocalAddr().(*net.UDPAddr).Port); err != nil {
		t.Fatal(err)
	}
	return client
}

func response(code int, cseq, body string) string {
	return fmt.Sprintf("HTTP/1.1 %d OK\r\nCSeq: %s\r\n\r\n%s", code, cseq, body)
}

func TestReadResendsLostRequest(t *testing.T) {
	t.Parallel()

	var first string
	client := newCloud(t, func(n int, cseq string) []string {
		if n == 1 {
			first = cseq
			return nil // lost
		}
		if cseq != first {
			return []string{response(400, cseq, "")}
		}
		return []string{response(200, cseq, "<body><US>host:1</US></body>")}
	})

	if err := client.Request("/online/p2psrv/device", ""); err != nil {
		t.Fatal(err)
	}
	res, err := client.Read()
	if err != nil {
		t.Fatal(err)
	}
	if res.Code != 200 || res.Body["body/US"] != "host:1" {
		t.Fatalf("response = %+v, want 200 to the same CSeq", res)
	}
}

// The second answer to a resent request must not pass for the next one.
func TestReadSkipsStaleResponse(t *testing.T) {
	t.Parallel()

	client := newCloud(t, func(n int, cseq string) []string {
		if n == 1 {
			return []string{response(200, cseq, ""), response(200, cseq, "")}
		}
		return []string{response(200, cseq, "<body><US>host:1</US></body>")}
	})

	for _, path := range []string{"/probe/p2psrv", "/online/p2psrv/device"} {
		if err := client.Request(path, ""); err != nil {
			t.Fatal(err)
		}
		res, err := client.Read()
		if err != nil {
			t.Fatal(err)
		}
		if path != "/probe/p2psrv" && res.Body["body/US"] != "host:1" {
			t.Fatalf("response to %s = %+v, want the one with US", path, res)
		}
	}
}

func TestReadAcceptsResponseWithoutCSeq(t *testing.T) {
	t.Parallel()

	for _, cseq := range []string{"0", ""} {
		client := newCloud(t, func(int, string) []string {
			return []string{response(200, cseq, "")}
		})
		if err := client.Request("/probe/p2psrv", ""); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Read(); err != nil {
			t.Fatalf("CSeq %q: %v", cseq, err)
		}
	}
}

// An interim response stops the resends: the device is already on it.
func TestReadDoesNotResendAfterInterim(t *testing.T) {
	t.Parallel()

	requests := make(chan struct{}, 10)
	client := newCloud(t, func(_ int, cseq string) []string {
		requests <- struct{}{}
		return []string{response(100, cseq, "")}
	})
	client.timeout = resendAfter + 500*time.Millisecond

	if err := client.Request("/device/device/p2p-channel", "<body/>"); err != nil {
		t.Fatal(err)
	}
	if res, err := client.Read(); err != nil || res.Code != 100 {
		t.Fatalf("Read = %+v, %v, want 100", res, err)
	}
	if _, err := client.Read(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Read = %v, want a timeout", err)
	}
	if got := len(requests); got != 1 {
		t.Fatalf("requests = %d, want 1", got)
	}
}

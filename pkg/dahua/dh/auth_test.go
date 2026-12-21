package dh

import (
	"strings"
	"testing"
	"time"
)

// element returns the text of the XML element name in s.
func element(s, name string) string {
	_, s, _ = strings.Cut(s, "<"+name+">")
	s, _, _ = strings.Cut(s, "</"+name+">")
	return s
}

func TestUnsaltedDeviceAuth(t *testing.T) {
	// The digest was computed outside of this code, for the empty salt.
	key := GetDeviceKey("admin", "secret", "")
	xml := GetDeviceAuth("admin", key, 123456789, "", "127.0.0.1:5000", time.Unix(1791815007, 0))
	if got, want := element(xml, "DevAuth"), "D5YLAJbwQkyBP2qn5AYyWn+rGqphYa9ffQ4FC98zLMM="; got != want {
		t.Fatalf("DevAuth = %s, want %s", got, want)
	}

	auth := newDeviceAuth(HandshakeOptions{Serial: "S", DeviceUsername: "admin", DevicePassword: "secret"}, "", 0)
	body, err := auth.p2pChannelBody("1 2", "127.0.0.1:5000")
	if err != nil {
		t.Fatal(err)
	}
	relay := auth.relayChannelBody("1.2.3.4:5", 0)
	for _, s := range []string{body, relay} {
		if element(s, "DevAuth") == "" || element(s, "UserName") != "admin" || element(s, "ClientId") != clientID("S") {
			t.Errorf("request is not signed: %s", s)
		}
		if strings.Contains(s, "RandSalt") {
			t.Errorf("request has a salt: %s", s)
		}
	}
	if element(body, "LocalAddr") != "127.0.0.1:5000" || element(body, "IpEncrpt") != "true" {
		t.Errorf("address is not plain: %s", body)
	}
}

func TestSaltedDeviceAuth(t *testing.T) {
	auth := newDeviceAuth(HandshakeOptions{DeviceUsername: "admin", DevicePassword: "secret"}, "abc", 0)
	body, err := auth.p2pChannelBody("1 2", "127.0.0.1:5000")
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := parseNonce(element(body, "Nonce"))
	if err != nil {
		t.Fatal(err)
	}
	if addr, err := DecryptAddr(auth.key, nonce, element(body, "LocalAddr")); err != nil || addr != "127.0.0.1:5000" {
		t.Errorf("LocalAddr = %q, %v", addr, err)
	}
	if element(body, "RandSalt") != "abc" || element(body, "IpEncrptV2") != "true" || strings.Contains(body, "ClientId") {
		t.Errorf("unexpected salted request: %s", body)
	}
	if relay := auth.relayChannelBody("1.2.3.4:5", 77); element(relay, "Nonce") != "77" {
		t.Errorf("relay-channel does not reuse the response nonce: %s", relay)
	}
}

func TestNoDeviceAuth(t *testing.T) {
	var auth *deviceAuth
	body, err := auth.p2pChannelBody("1 2", "127.0.0.1:5000")
	if err != nil {
		t.Fatal(err)
	}
	if want := "<body><Identify>1 2</Identify><IpEncrpt>true</IpEncrpt><LocalAddr>127.0.0.1:5000</LocalAddr><version>5.0.0</version></body>"; body != want {
		t.Errorf("p2p-channel body = %s", body)
	}
	if got := auth.relayChannelBody("1.2.3.4:5", 0); got != "<body><agentAddr>1.2.3.4:5</agentAddr></body>" {
		t.Errorf("relay-channel body = %s", got)
	}
}

func TestClockOffset(t *testing.T) {
	t.Parallel()

	const skew = 5 * time.Hour
	client := newCloud(t, func(n int, cseq string) []string {
		date := time.Now().Add(skew).UTC().Format(time.RFC3339)
		return []string{"HTTP/1.1 401 Unauthorized\r\nCSeq: " + cseq + "\r\nDate: " + date + "\r\n\r\n<body><Error>TimeOut</Error></body>"}
	})
	if err := client.Request("/probe/p2psrv", ""); err != nil {
		t.Fatal(err)
	}
	res, err := client.Read()
	if err != nil {
		t.Fatal(err)
	}
	offset := res.clockOffset()
	if (offset - skew).Abs() > 2*time.Second {
		t.Fatalf("offset = %s, want %s", offset, skew)
	}

	auth := newDeviceAuth(HandshakeOptions{DeviceUsername: "a", DevicePassword: "b"}, "", offset)
	date, err := parseNonce(element(auth.sign(1, ""), "CreateDate"))
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(time.Unix(int64(date), 0)) - skew; d.Abs() > 3*time.Second {
		t.Errorf("CreateDate is %s from the server time", d)
	}

	for _, bad := range []string{"", "yesterday"} {
		if got := (&Response{Headers: map[string]string{"Date": bad}}).clockOffset(); got != 0 {
			t.Errorf("offset for Date %q = %s, want 0", bad, got)
		}
	}
}

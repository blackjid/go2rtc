// Package dh implements the Dahua P2P protocol for camera connectivity.
package dh

import (
	"bytes"
	cryptorand "crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Constants for the Dahua P2P service
const (
	MainServer = "www.easy4ipcloud.com"
	MainPort   = 8800

	// Authentication credentials (public API credentials)
	Username = "cba1b29e32cb17aa46b8ff9e73c7f40b"
	UserKey  = "996103384cdf19179e19243e959bbf8b"

	// DefaultTimeout bounds each request/response exchange with the cloud.
	DefaultTimeout = 10 * time.Second

	// resendAfter is how long a request may go unanswered before it is sent
	// again, doubling each time. The cloud answers most requests in 60ms and
	// the slowest seen took 600ms, so a longer wait means a lost datagram.
	resendAfter = time.Second

	// DefaultHandshakeBudget bounds a whole handshake. A healthy one takes about
	// three seconds; this leaves room for a slow cloud without letting a
	// dead device hold a stream for minutes.
	DefaultHandshakeBudget = 45 * time.Second
)

// Errors
var (
	ErrDeviceNotFound       = errors.New("device not found")
	ErrAuthenticationFailed = errors.New("authentication failed")
	ErrTimeout              = errors.New("connection timeout")
	ErrInvalidResponse      = errors.New("invalid response from server")
)

// Response represents a parsed DH HTTP response
type Response struct {
	Version string
	Code    int
	Status  string
	Headers map[string]string
	Body    map[string]string // Flattened XML body
}

// XMLBody is used for parsing the XML body
type XMLBody struct {
	XMLName xml.Name
	Content string `xml:",innerxml"`
}

// parseXMLBody parses XML body into a flattened map with paths as keys
func parseXMLBody(xmlStr string) map[string]string {
	result := make(map[string]string)

	decoder := xml.NewDecoder(strings.NewReader(xmlStr))
	var stack []string

	for {
		token, err := decoder.Token()
		if err != nil {
			break
		}

		switch t := token.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			text := strings.TrimSpace(string(t))
			if text != "" && len(stack) > 0 {
				key := strings.Join(stack, "/")
				result[key] = text
			}
		}
	}

	return result
}

// ParseResponse parses a DH HTTP response.
// Accepts both CRLF and LF line endings, since servers occasionally omit CR.
func ParseResponse(data string) (*Response, error) {
	// Normalize to CRLF so header/body separator handling is uniform.
	normalized := strings.ReplaceAll(strings.ReplaceAll(data, "\r\n", "\n"), "\n", "\r\n")
	parts := strings.SplitN(normalized, "\r\n\r\n", 2)
	if len(parts) < 2 {
		return nil, ErrInvalidResponse
	}

	head := parts[0]
	body := parts[1]

	lines := strings.Split(head, "\r\n")
	if len(lines) < 1 {
		return nil, ErrInvalidResponse
	}

	// Parse status line
	statusParts := strings.SplitN(lines[0], " ", 3)
	if len(statusParts) < 3 {
		return nil, ErrInvalidResponse
	}

	code, err := strconv.Atoi(statusParts[1])
	if err != nil {
		return nil, ErrInvalidResponse
	}

	// Parse headers
	headers := make(map[string]string)
	for _, line := range lines[1:] {
		if idx := strings.Index(line, ": "); idx > 0 {
			headers[line[:idx]] = line[idx+2:]
		}
	}

	// Parse XML body if present
	var bodyMap map[string]string
	if strings.TrimSpace(body) != "" {
		bodyMap = parseXMLBody(body)
	}

	return &Response{
		Version: statusParts[0],
		Code:    code,
		Status:  statusParts[2],
		Headers: headers,
		Body:    bodyMap,
	}, nil
}

// clockOffset returns how far the server's clock is ahead of ours, 0 if the
// response has no valid Date. The cloud answers 401 TimeOut to a request signed
// with a time too far from its own; that answer has a Date too.
func (r *Response) clockOffset() time.Duration {
	date, err := time.Parse(time.RFC3339, r.Headers["Date"])
	if err != nil {
		return 0
	}
	return time.Until(date)
}

// UDPClient wraps a UDP connection with DH protocol methods
type UDPClient struct {
	conn    *net.UDPConn
	laddr   *net.UDPAddr
	raddr   *net.UDPAddr
	timeout time.Duration
	cseq    uint32

	// request repeats the outstanding request, nil once it is answered.
	request func() error
	trace   func(format string, v ...any)

	// clockOffset is added to the local time to sign requests.
	clockOffset time.Duration

	// deadline, when set, caps every read: the handshake's overall budget.
	deadline time.Time
}

// readBufs holds datagram-sized read buffers. Reading into a fresh 64KB slice
// and returning a window of it pinned the whole 64KB behind every queued
// packet; reads now borrow a buffer and return an exact-size copy.
var readBufs = sync.Pool{New: func() any { b := make([]byte, 65535); return &b }}

// setReadTimeout arms the read deadline for one read, capped by c.deadline.
// It reports whether a deadline was set, so the caller can clear it after.
func (c *UDPClient) setReadTimeout(timeout time.Duration) (bool, error) {
	var d time.Time
	if timeout > 0 {
		d = time.Now().Add(timeout)
	}
	if !c.deadline.IsZero() && (d.IsZero() || c.deadline.Before(d)) {
		d = c.deadline
	}
	if d.IsZero() {
		return false, nil
	}
	return true, c.conn.SetReadDeadline(d)
}

// NewUDPClient creates a new UDP client on a random port.
func NewUDPClient(timeout time.Duration) (*UDPClient, error) {
	return NewUDPClientPort(timeout, 0)
}

// NewUDPClientPort creates a new UDP client on a specific local port.
// Pass 0 for a random ephemeral port.
func NewUDPClientPort(timeout time.Duration, localPort int) (*UDPClient, error) {
	laddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("0.0.0.0:%d", localPort))
	if err != nil {
		return nil, err
	}

	conn, err := net.ListenUDP("udp", laddr)
	if err != nil {
		return nil, err
	}

	return &UDPClient{
		conn:    conn,
		laddr:   conn.LocalAddr().(*net.UDPAddr),
		timeout: timeout,
	}, nil
}

// LocalPort returns the local UDP port
func (c *UDPClient) LocalPort() int {
	return c.laddr.Port
}

// Connect sets the remote address
func (c *UDPClient) Connect(host string, port int) error {
	raddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return err
	}
	c.raddr = raddr
	return nil
}

// Close closes the UDP connection
func (c *UDPClient) Close() error {
	return c.conn.Close()
}

// Send sends raw data to the remote address
func (c *UDPClient) Send(data []byte) error {
	if c.raddr == nil {
		return errors.New("not connected")
	}
	_, err := c.conn.WriteToUDP(data, c.raddr)
	return err
}

// SendTo sends raw data to a specific address without changing the default raddr.
func (c *UDPClient) SendTo(data []byte, addr *net.UDPAddr) error {
	_, err := c.conn.WriteToUDP(data, addr)
	return err
}

// SetWriteDeadline sets the deadline for writes on the UDP socket.
func (c *UDPClient) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

// RecvFrom receives data with timeout and returns the source address.
func (c *UDPClient) RecvFrom(timeout time.Duration) ([]byte, *net.UDPAddr, error) {
	if set, err := c.setReadTimeout(timeout); err != nil {
		return nil, nil, err
	} else if set {
		defer func() { _ = c.conn.SetReadDeadline(time.Time{}) }()
	}
	bp := readBufs.Get().(*[]byte)
	defer readBufs.Put(bp)
	n, addr, err := c.conn.ReadFromUDP(*bp)
	if err != nil {
		return nil, nil, err
	}
	return bytes.Clone((*bp)[:n]), addr, nil
}

// Recv receives data with timeout
func (c *UDPClient) Recv(timeout time.Duration) ([]byte, error) {
	if set, err := c.setReadTimeout(timeout); err != nil {
		return nil, err
	} else if set {
		defer func() { _ = c.conn.SetReadDeadline(time.Time{}) }()
	}

	bp := readBufs.Get().(*[]byte)
	defer readBufs.Put(bp)
	for {
		n, addr, err := c.conn.ReadFromUDP(*bp)
		if err != nil {
			return nil, err
		}
		if sameUDPAddr(addr, c.raddr) {
			return bytes.Clone((*bp)[:n]), nil
		}
	}
}

func sameUDPAddr(a, b *net.UDPAddr) bool {
	return a != nil && b != nil && a.Port == b.Port && a.IP.Equal(b.IP)
}

// generateAuth generates WSSE authentication header.
// The nonce must be unpredictable to prevent replay of the signed digest,
// so it's drawn from crypto/rand rather than math/rand.
func generateAuth(now time.Time) string {
	nonceBytes := RandomBytes(4)
	nonce := binary.BigEndian.Uint32(nonceBytes)
	currDate := now.UTC().Format("2006-01-02T15:04:05Z")

	// Generate password digest: SHA1(nonce + date + "DHP2P:" + username + ":" + userkey)
	pwd := fmt.Sprintf("%d%sDHP2P:%s:%s", nonce, currDate, Username, UserKey)
	hasher := sha1.New()
	hasher.Write([]byte(pwd))
	digest := base64.StdEncoding.EncodeToString(hasher.Sum(nil))

	return fmt.Sprintf("WSSE profile=\"UsernameToken\"\r\nX-WSSE: UsernameToken Username=\"%s\", PasswordDigest=\"%s\", Nonce=\"%d\", Created=\"%s\"",
		Username, digest, nonce, currDate)
}

// Request sends a DH HTTP request. Read repeats it until it is answered.
func (c *UDPClient) Request(path string, body string) error {
	c.cseq++
	c.request = func() error { return c.sendRequest(path, body) }
	return c.request()
}

func (c *UDPClient) sendRequest(path string, body string) error {
	method := "DHGET"
	if body != "" {
		method = "DHPOST"
	}

	auth := generateAuth(time.Now().Add(c.clockOffset))

	req := fmt.Sprintf("%s %s HTTP/1.1\r\nCSeq: %d\r\nAuthorization: %s\r\n\r\n%s",
		method, path, c.cseq, auth, body)

	return c.Send([]byte(req))
}

// Read reads and parses the response to the last Request, repeating the request
// while it goes unanswered. An interim response (100) counts as an answer.
func (c *UDPClient) Read() (*Response, error) {
	end := time.Now().Add(c.timeout)
	if !c.deadline.IsZero() && c.deadline.Before(end) {
		end = c.deadline
	}
	interval := resendAfter
	resendAt := time.Now().Add(interval)

	for {
		wait := time.Until(end)
		if wait <= 0 {
			return nil, os.ErrDeadlineExceeded
		}
		if c.request != nil {
			// at least 1ms, because Recv takes zero for no timeout
			wait = min(wait, max(time.Until(resendAt), time.Millisecond))
		}

		data, err := c.Recv(wait)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			if c.request == nil || time.Until(end) <= 0 {
				return nil, err
			}
			if c.trace != nil {
				c.trace("no answer from %s, resending request cseq=%d", c.raddr, c.cseq)
			}
			if err = c.request(); err != nil {
				return nil, err
			}
			interval *= 2
			resendAt = time.Now().Add(interval)
			continue
		}
		if err != nil {
			return nil, err
		}

		res, err := ParseResponse(string(data))
		if err != nil {
			return nil, err
		}
		if !c.answers(res) {
			continue // ex. second answer to a request that was sent twice
		}
		c.request = nil
		return res, nil
	}
}

// answers reports whether res belongs to the last request. A response without
// a usable CSeq is accepted: rejecting it would fail the handshake.
func (c *UDPClient) answers(res *Response) bool {
	cseq, err := strconv.ParseUint(res.Headers["CSeq"], 10, 32)
	return err != nil || cseq == 0 || uint32(cseq) == c.cseq
}

// ReadRaw reads raw data
func (c *UDPClient) ReadRaw(timeout time.Duration) ([]byte, error) {
	return c.Recv(timeout)
}

// splitHostPort validates a host:port address received from the P2P service.
func splitHostPort(address string) (string, int, error) {
	host, rawPort, err := net.SplitHostPort(address)
	if err != nil {
		return "", 0, ErrInvalidResponse
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, ErrInvalidResponse
	}
	return host, port, nil
}

// ipToBytes converts an IPv4 host:port to bytes with inversion.
func ipToBytes(address string) ([]byte, error) {
	host, port, err := splitHostPort(address)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host).To4()
	if ip == nil {
		return nil, ErrInvalidResponse
	}

	result := make([]byte, 6)
	result[0] = byte(port >> 8)
	result[1] = byte(port)
	result[2] = ip[0]
	result[3] = ip[1]
	result[4] = ip[2]
	result[5] = ip[3]

	// Invert all bytes
	for i := range result {
		result[i] = ^result[i]
	}

	return result, nil
}

// RandomBytes generates cryptographically random bytes for protocol nonces
// and IDs that feed into HMAC authentication. crypto/rand.Read on current
// platforms does not fail in practice; we panic on error because a broken
// RNG indicates a fundamentally unhealthy system.
func RandomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := cryptorand.Read(b); err != nil {
		panic(fmt.Errorf("crypto/rand failed: %w", err))
	}
	return b
}

// formatIdentify formats the identify bytes as fixed-width hex ("00 ff 1a 05")
// so the device sees consistent field widths regardless of byte value.
func formatIdentify(id []byte) string {
	parts := make([]string, len(id))
	for i, b := range id {
		parts[i] = fmt.Sprintf("%02x", b)
	}
	return strings.Join(parts, " ")
}

package mixed

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/xmapst/xtun/internal/monitor"
)

func waitForTraffic(t *testing.T, manager *monitor.Manager, closed bool, want monitor.Traffic) monitor.Snapshot {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		snapshot := manager.Snapshot(closed)
		if snapshot.Traffic == want && (!closed || (len(snapshot.Connections) > 0 && snapshot.Connections[0].Closed != nil)) {
			return snapshot
		}
		if time.Now().After(deadline) {
			t.Fatalf("traffic = %+v, want %+v", snapshot.Traffic, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestHTTPFourWayTraffic(t *testing.T) {
	target, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	_ = target.SetDeadline(time.Now().Add(5 * time.Second))
	client, manager := startMixed(t, "127.0.0.1")
	targetAddr := target.Addr().String()
	proxyHeader := "PROXY TCP4 192.0.2.42 127.0.0.1 23000 7890\r\n"
	request := "POST http://" + targetAddr + "/test HTTP/1.1\r\nHost: " + targetAddr +
		"\r\nProxy-Authorization: Basic credentials\r\nTransfer-Encoding: chunked\r\nTrailer: Proxy-Authorization\r\n\r\n" +
		"5\r\nhello\r\n0\r\nProxy-Authorization: Basic trailer\r\n\r\n"
	if _, err := io.WriteString(client, proxyHeader+request+"unused read-ahead\r\n"); err != nil {
		t.Fatal(err)
	}
	upstream, err := target.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	_ = upstream.SetDeadline(time.Now().Add(5 * time.Second))
	var rawRequest bytes.Buffer
	req, err := http.ReadRequest(bufio.NewReader(io.TeeReader(upstream, &rawRequest)))
	if err != nil {
		t.Fatal(err)
	}
	var body []byte
	body, err = io.ReadAll(req.Body)
	_ = req.Body.Close()
	if err != nil || string(body) != "hello" {
		t.Fatalf("body = %q, %v", body, err)
	}
	if strings.Contains(strings.ToLower(rawRequest.String()), "proxy-authorization") {
		t.Fatalf("proxy credentials reached the target: %q", rawRequest.String())
	}
	response := "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\nProxy-Authenticate: Basic unused\r\n\r\nworld"
	if _, err := io.WriteString(upstream, response); err != nil {
		t.Fatal(err)
	}
	_ = upstream.Close()
	reply, err := io.ReadAll(client)
	if err != nil || !bytes.HasSuffix(reply, []byte("world")) || bytes.Contains(reply, []byte("Proxy-Authenticate:")) {
		t.Fatalf("client reply = %q, %v", reply, err)
	}
	want := monitor.Traffic{
		InboundRX: int64(len(request)), InboundTX: int64(len(reply)),
		OutboundRX: int64(len(response)), OutboundTX: int64(rawRequest.Len()),
	}
	snapshot := waitForTraffic(t, manager, true, want)
	conn := snapshot.Connections[0]
	if conn.Traffic != want || conn.Source != "192.0.2.42:23000" || conn.ProxyPeer != client.LocalAddr().String() ||
		conn.Path != "mixed-proxy" || conn.Remote != targetAddr {
		t.Fatalf("unexpected session %+v", conn)
	}
}

func TestHTTPReplyBeforeRequestBodyEnds(t *testing.T) {
	target, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	_ = target.SetDeadline(time.Now().Add(5 * time.Second))
	client, manager := startMixed(t, "127.0.0.1")
	targetAddr := target.Addr().String()
	header := "POST http://" + targetAddr + "/test HTTP/1.1\r\nHost: " + targetAddr + "\r\nContent-Length: 100000\r\n\r\n"
	prefix := strings.Repeat("x", 16384)
	if _, err := io.WriteString(client, header+prefix); err != nil {
		t.Fatal(err)
	}
	upstream, err := target.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	_ = upstream.SetDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(upstream)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	forwarded := make([]byte, 4096)
	if _, err := io.ReadFull(reader, forwarded); err != nil || string(forwarded) != prefix[:len(forwarded)] {
		t.Fatalf("read forwarded body: %v", err)
	}
	response := "HTTP/1.1 413 Request Entity Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(upstream, response); err != nil {
		t.Fatal(err)
	}
	if err := upstream.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(client)
	if err != nil || !bytes.HasPrefix(reply, []byte("HTTP/1.1 413 ")) {
		t.Fatalf("client reply = %q, %v", reply, err)
	}
	snapshot := manager.Snapshot(true)
	if len(snapshot.Connections) != 1 || snapshot.Connections[0].Closed == nil {
		t.Fatalf("session did not close: %+v", snapshot.Connections)
	}
	traffic := snapshot.Traffic
	if traffic.InboundRX < int64(len(header)+len(forwarded)) || traffic.InboundRX > int64(len(header)+len(prefix)) ||
		traffic.InboundTX != int64(len(reply)) || traffic.OutboundRX != int64(len(response)) ||
		traffic.OutboundTX < int64(len(forwarded)) ||
		snapshot.Connections[0].Traffic != traffic {
		t.Fatalf("unexpected traffic %+v", snapshot)
	}
}

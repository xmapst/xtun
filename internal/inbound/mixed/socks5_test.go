package mixed

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestSOCKS5Connect(t *testing.T) {
	target, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	_ = target.SetDeadline(time.Now().Add(5 * time.Second))
	client, _ := startSOCKS5(t, "127.0.0.1", false)
	request := []byte{5, 1, 0, 1, 127, 0, 0, 1}
	request = binary.BigEndian.AppendUint16(request, uint16(target.Addr().(*net.TCPAddr).Port))
	if _, err := client.Write(append(request, "hello"...)); err != nil {
		t.Fatal(err)
	}
	checkReply(t, client, []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	upstream, err := target.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	_ = upstream.SetDeadline(time.Now().Add(5 * time.Second))
	checkReply(t, upstream, []byte("hello"))
}

func TestSOCKS5CommandErrors(t *testing.T) {
	for _, tc := range []struct {
		name    string
		request []byte
		code    byte
	}{
		{"CONNECT port zero", []byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 0}, 1},
		{"BIND", []byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0}, 7},
		{"UDP unsupported address", []byte{5, 3, 0, 2}, 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, _ := startSOCKS5(t, "127.0.0.1", false)
			if _, err := client.Write(tc.request); err != nil {
				t.Fatal(err)
			}
			checkReply(t, client, []byte{5, tc.code, 0, 1, 0, 0, 0, 0, 0, 0})
		})
	}
}

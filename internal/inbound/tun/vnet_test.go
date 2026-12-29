package tun

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/xmapst/xtun/internal/mipstack"
)

func testVnetDevice(t *testing.T) (*vnetDevice, func() []byte) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fds[0]), "vnet-test")
	t.Cleanup(func() { _ = file.Close() })
	t.Cleanup(func() { _ = unix.Close(fds[1]) })
	device, err := newVnetDevice(file)
	if err != nil {
		t.Fatal(err)
	}
	return device, func() []byte {
		t.Helper()
		buffer := make([]byte, 2048)
		n, err := unix.Read(fds[1], buffer)
		if err != nil {
			t.Fatal(err)
		}
		return buffer[:n]
	}
}

func testVnetTCP(t *testing.T, source, target netip.Addr, sequence, ack uint32, flags uint16, payload []byte) []byte {
	t.Helper()
	segment := mipstack.TCPSegment{
		Source:               netip.AddrPortFrom(source, 4096),
		Destination:          netip.AddrPortFrom(target, 8000),
		SequenceNumber:       sequence,
		AcknowledgmentNumber: ack,
		Flags:                flags,
		WindowSize:           3000,
		Options:              []byte{1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2},
		Payload:              payload,
	}
	wire, err := segment.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	packet := mipstack.IPPacket{
		Source:       source,
		Destination:  target,
		Protocol:     mipstack.ProtocolTCP,
		HopLimit:     47,
		TrafficClass: 72,
		DontFragment: source.Is4(),
		Payload:      wire,
	}
	wire, err = packet.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestVnetTCPSegmentationFrame(t *testing.T) {
	for _, family := range []struct {
		name, source, target string
		ipSize, gsoType      int
	}{
		{"IPv4", "192.0.2.1", "192.0.2.2", 20, vnetGSOTCPv4},
		{"IPv6", "2001:db8::1", "2001:db8::2", 40, vnetGSOTCPv6},
	} {
		t.Run(family.name, func(t *testing.T) {
			device, receive := testVnetDevice(t)
			source, target := netip.MustParseAddr(family.source), netip.MustParseAddr(family.target)
			first, middle, last := []byte("01234567"), []byte("89abcdef"), []byte("ghi")
			seq := ^uint32(0) - 4
			flags := uint16(mipstack.TCPFlagACK)
			packets := [][]byte{
				testVnetTCP(t, source, target, seq, 1, flags, first),
				testVnetTCP(t, source, target, seq+8, 1, flags, middle),
				testVnetTCP(t, source, target, seq+16, 1, flags|mipstack.TCPFlagPSH, last),
			}
			original := slices.Clone(packets[0])
			if err := device.writePackets(packets); err != nil {
				t.Fatal(err)
			}
			got := receive()
			header := got[:vnetHeaderSize]
			if header[0] != vnetNeedsChecksum || int(header[1]) != family.gsoType ||
				binary.LittleEndian.Uint16(header[2:4]) != uint16(family.ipSize+32) ||
				binary.LittleEndian.Uint16(header[4:6]) != 8 ||
				binary.LittleEndian.Uint16(header[6:8]) != uint16(family.ipSize) ||
				binary.LittleEndian.Uint16(header[8:10]) != 16 {
				t.Fatalf("unexpected virtio header %x", header)
			}
			if !bytes.Equal(original, packets[0]) {
				t.Fatal("write modified a borrowed packet")
			}
			ip, err := mipstack.ParseIPPacket(got[vnetHeaderSize:])
			if err != nil {
				t.Fatal(err)
			}
			// Complete the checksum the same way as the kernel's partial
			// checksum path, then verify it with the regular decoder.
			binary.BigEndian.PutUint16(ip.Payload[16:18], mipstack.InternetChecksum(ip.Payload))
			tcp, err := ip.TCPSegment()
			if err != nil {
				t.Fatal(err)
			}
			if tcp.SequenceNumber != seq || tcp.Flags != flags|mipstack.TCPFlagPSH ||
				!bytes.Equal(tcp.Payload, slices.Concat(first, middle, last)) {
				t.Fatalf("unexpected aggregate TCP segment %+v", tcp)
			}
		})
	}
}

func TestVnetTCPBatchKeepsPacketsInOrder(t *testing.T) {
	for _, rejectGSO := range []bool{false, true} {
		device, receive := testVnetDevice(t)
		source, target := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
		flags := uint16(mipstack.TCPFlagACK)
		packets := [][]byte{
			testVnetTCP(t, source, target, 0, 1, flags, []byte("abcd")),
			testVnetTCP(t, source, target, 4, 2, flags, []byte("efgh")),
			testVnetTCP(t, source, target, 8, 2, flags, []byte("ijkl")),
			testVnetTCP(t, source, target, 12, 2, flags, nil),
		}
		if rejectGSO {
			device.write = func(uintptr) bool {
				device.writeErr = unix.EINVAL
				return true
			}
		} else {
			// Keep an intermediate PUSH on its original segment.
			packets[1] = testVnetTCP(t, source, target, 4, 2, flags|mipstack.TCPFlagPSH, []byte("efgh"))
		}
		if err := device.writePackets(packets); err != nil {
			t.Fatal(err)
		}
		for index, packet := range packets {
			frame := receive()
			if !bytes.Equal(frame[:vnetHeaderSize], make([]byte, vnetHeaderSize)) ||
				!bytes.Equal(frame[vnetHeaderSize:], packet) {
				t.Fatalf("packet %d changed or reordered", index)
			}
		}
		if device.gsoRejected != rejectGSO {
			t.Fatalf("gsoRejected = %v, want %v", device.gsoRejected, rejectGSO)
		}
	}
}

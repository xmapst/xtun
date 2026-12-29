package tun

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/xmapst/xtun/internal/mipstack"
)

const (
	vnetHeaderSize    = 10
	vnetNeedsChecksum = 1
	vnetGSOTCPv4      = 1
	vnetGSOTCPv6      = 4

	// The header and seven payload slices fit in unix.Writev's stack iovecs.
	vnetMaxSegments = 7
)

var (
	errVnetUnavailable = errors.New("unsupported TUN virtio header")
	errVnetPacket      = errors.New("invalid TUN virtio packet")
)

func configureVnetHeader(fd int) error {
	if err := unix.IoctlSetPointerInt(fd, unix.TUNSETVNETHDRSZ, vnetHeaderSize); err != nil {
		return err
	}
	if err := unix.IoctlSetPointerInt(fd, unix.TUNSETVNETLE, 1); err != nil {
		return err
	}
	// Enable batching only from userspace into the kernel. The receive path
	// continues to obtain one complete, checksummed packet per read.
	return unix.IoctlSetInt(fd, unix.TUNSETOFFLOAD, 0)
}

// vnetDevice has one reader and one writer. RawConn preserves the Go poller's
// cancellation and descriptor lifetime while each readv/writev moves a frame.
type vnetDevice struct {
	raw          syscall.RawConn
	readErr      error
	writeErr     error
	file         *os.File
	read         func(uintptr) bool
	write        func(uintptr) bool
	groupVectors [1 + vnetMaxSegments][]byte
	readPayload  []byte
	writeVectors [][]byte
	readCount    int
	writeCount   int
	plainFrame   [vnetHeaderSize + 2048]byte
	groupHeader  [vnetHeaderSize + 40 + 60]byte
	readHeader   [vnetHeaderSize]byte
	plainHeader  [vnetHeaderSize]byte
	gsoRejected  bool
}

func newVnetDevice(file *os.File) (*vnetDevice, error) {
	raw, err := file.SyscallConn()
	if err != nil {
		return nil, err
	}
	d := &vnetDevice{file: file, raw: raw}
	d.read = d.rawRead
	d.write = d.rawWrite
	return d, nil
}

func (d *vnetDevice) Close() error { return d.file.Close() }

func (d *vnetDevice) rawRead(fd uintptr) bool {
	for {
		d.readCount, d.readErr = unix.Readv(int(fd), [][]byte{d.readHeader[:], d.readPayload})
		if d.readErr != unix.EINTR {
			return d.readErr != unix.EAGAIN
		}
	}
}

func (d *vnetDevice) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	d.readPayload = p
	err := d.raw.Read(d.read)
	d.readPayload = nil
	if err != nil {
		return 0, err
	}
	if d.readErr != nil {
		return 0, d.readErr
	}
	if d.readCount == 0 {
		return 0, io.EOF
	}
	if d.readCount < vnetHeaderSize || !d.validVnetInput(d.readHeader[:]) {
		return 0, errVnetPacket
	}
	return d.readCount - vnetHeaderSize, nil
}

func (d *vnetDevice) rawWrite(fd uintptr) bool {
	for {
		d.writeCount, d.writeErr = unix.Writev(int(fd), d.writeVectors)
		if d.writeErr != unix.EINTR {
			return d.writeErr != unix.EAGAIN
		}
	}
}

func (d *vnetDevice) writeFrame(vectors [][]byte, size int) error {
	d.writeVectors = vectors
	err := d.raw.Write(d.write)
	d.writeVectors = nil
	if err != nil {
		return err
	}
	if d.writeErr != nil {
		return d.writeErr
	}
	if d.writeCount != size {
		return io.ErrShortWrite
	}
	return nil
}

func (d *vnetDevice) Write(packet []byte) (int, error) {
	// Small packets fit in reusable contiguous storage and use the ordinary
	// file fast path. Keep large packets vectored to avoid a large copy.
	if len(packet) <= len(d.plainFrame)-vnetHeaderSize {
		frame := d.plainFrame[:vnetHeaderSize+len(packet)]
		copy(frame[vnetHeaderSize:], packet)
		n, err := d.file.Write(frame)
		if err != nil {
			return 0, err
		}
		if n != len(frame) {
			return 0, io.ErrShortWrite
		}
		return len(packet), nil
	}
	d.groupVectors[0], d.groupVectors[1] = d.plainHeader[:], packet
	err := d.writeFrame(d.groupVectors[:2], vnetHeaderSize+len(packet))
	d.groupVectors[1] = nil
	if err != nil {
		return 0, err
	}
	return len(packet), nil
}

// vnetTCPSegment describes a TCP data segment that can use a shared GSO header.
type vnetTCPSegment struct {
	ip, tcp, payload []byte
	sequence         uint32
	push             bool
}

func parseVnetTCP(packet []byte) (vnetTCPSegment, bool) {
	if len(packet) <= 40 {
		return vnetTCPSegment{}, false
	}
	var ipSize int
	switch packet[0] >> 4 {
	case 4:
		if packet[0] != 0x45 || packet[9] != mipstack.ProtocolTCP ||
			binary.BigEndian.Uint16(packet[2:4]) != uint16(len(packet)) ||
			binary.BigEndian.Uint32(packet[4:8]) != 0x4000 {
			return vnetTCPSegment{}, false
		}
		ipSize = 20
	case 6:
		if len(packet) <= 60 || packet[6] != mipstack.ProtocolTCP ||
			binary.BigEndian.Uint16(packet[4:6]) != uint16(len(packet)-40) {
			return vnetTCPSegment{}, false
		}
		ipSize = 40
	default:
		return vnetTCPSegment{}, false
	}
	tcp := packet[ipSize:]
	tcpSize := int(tcp[12]>>4) * 4
	if tcpSize < 20 || tcpSize >= len(tcp) || tcp[12]&0x0f != 0 ||
		tcp[13]&^byte(mipstack.TCPFlagPSH) != mipstack.TCPFlagACK || tcp[18]|tcp[19] != 0 {
		return vnetTCPSegment{}, false
	}
	return vnetTCPSegment{
		ip: packet[:ipSize], tcp: tcp[:tcpSize], payload: tcp[tcpSize:],
		sequence: binary.BigEndian.Uint32(tcp[4:8]), push: tcp[13]&mipstack.TCPFlagPSH != 0,
	}, true
}

func (s vnetTCPSegment) sameHeader(next vnetTCPSegment) bool {
	if len(s.ip) != len(next.ip) {
		return false
	}
	if len(s.ip) == 20 {
		if s.ip[1] != next.ip[1] || s.ip[8] != next.ip[8] || !bytes.Equal(s.ip[12:], next.ip[12:]) {
			return false
		}
	} else if !bytes.Equal(s.ip[:4], next.ip[:4]) || !bytes.Equal(s.ip[7:], next.ip[7:]) {
		return false
	}
	return s.tcp[12] == next.tcp[12] && bytes.Equal(s.tcp[:4], next.tcp[:4]) &&
		bytes.Equal(s.tcp[8:12], next.tcp[8:12]) && bytes.Equal(s.tcp[14:16], next.tcp[14:16]) &&
		bytes.Equal(s.tcp[20:], next.tcp[20:])
}

func (d *vnetDevice) writePackets(packets [][]byte) error {
	for len(packets) > 1 && !d.gsoRejected {
		first, ok := parseVnetTCP(packets[0])
		count := 1
		payloadSize := len(first.payload)
		last := first
		if ok {
			for count < min(len(packets), vnetMaxSegments) && !last.push && len(last.payload) == len(first.payload) {
				next, ok := parseVnetTCP(packets[count])
				if !ok || next.sequence != last.sequence+uint32(len(last.payload)) ||
					len(next.payload) > len(first.payload) ||
					len(first.ip)+len(first.tcp)+payloadSize+len(next.payload) > 65535 ||
					!first.sameHeader(next) {
					break
				}
				count++
				d.groupVectors[count] = next.payload
				payloadSize += len(next.payload)
				last = next
			}
		}
		if count == 1 {
			if _, err := d.Write(packets[0]); err != nil {
				return err
			}
		} else if err := d.writeTCPGroup(first, last.push, count, payloadSize); err != nil {
			if !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.EOPNOTSUPP) {
				return err
			}
			// Linux rejects an unsupported GSO header before accepting any
			// bytes. Retry this group and subsequent packets as plain frames.
			d.gsoRejected = true
			break
		}
		packets = packets[count:]
	}
	for _, packet := range packets {
		if _, err := d.Write(packet); err != nil {
			return err
		}
	}
	return nil
}

func (d *vnetDevice) writeTCPGroup(first vnetTCPSegment, push bool, count, payloadSize int) error {
	headerSize := len(first.ip) + len(first.tcp)
	header := d.groupHeader[:vnetHeaderSize+headerSize]
	vnet := header[:vnetHeaderSize]
	vnet[0] = vnetNeedsChecksum
	vnet[1] = vnetGSOTCPv4
	binary.LittleEndian.PutUint16(vnet[2:4], uint16(headerSize))
	binary.LittleEndian.PutUint16(vnet[4:6], uint16(len(first.payload)))
	binary.LittleEndian.PutUint16(vnet[6:8], uint16(len(first.ip)))
	binary.LittleEndian.PutUint16(vnet[8:10], 16)
	ip := header[vnetHeaderSize : vnetHeaderSize+len(first.ip)]
	tcp := header[vnetHeaderSize+len(first.ip):]
	copy(ip, first.ip)
	copy(tcp, first.tcp)
	if push {
		tcp[13] |= mipstack.TCPFlagPSH
	}
	tcpSize := uint16(len(tcp) + payloadSize)
	lengthHigh, lengthLow := byte(tcpSize>>8), byte(tcpSize)
	var seed uint16
	if len(ip) == 20 {
		binary.BigEndian.PutUint16(ip[2:4], uint16(headerSize+payloadSize))
		ip[10], ip[11] = 0, 0
		binary.BigEndian.PutUint16(ip[10:12], mipstack.InternetChecksum(ip))
		seed = ^mipstack.InternetChecksumParts(ip[12:], []byte{0, mipstack.ProtocolTCP, lengthHigh, lengthLow})
	} else {
		vnet[1] = vnetGSOTCPv6
		binary.BigEndian.PutUint16(ip[4:6], tcpSize)
		seed = ^mipstack.InternetChecksumParts(ip[8:], []byte{0, 0, lengthHigh, lengthLow, 0, 0, 0, mipstack.ProtocolTCP})
	}
	binary.BigEndian.PutUint16(tcp[16:18], seed)
	d.groupVectors[0], d.groupVectors[1] = header, first.payload
	err := d.writeFrame(d.groupVectors[:1+count], vnetHeaderSize+headerSize+payloadSize)
	clear(d.groupVectors[1 : 1+count])
	return err
}

// readPacket uses caller-provided header space to keep the device read on the
// ordinary file fast path while returning the original packet without a copy.
func (d *vnetDevice) readPacket(buffer []byte) ([]byte, error) {
	n, err := d.file.Read(buffer)
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	if n < vnetHeaderSize || !d.validVnetInput(buffer[:n]) {
		return nil, errVnetPacket
	}
	return buffer[vnetHeaderSize:n], nil
}

// Kernel-to-userspace offload is disabled. DATA_VALID is harmless because
// mipstack still verifies the checksum of the complete IP packet.
func (d *vnetDevice) validVnetInput(header []byte) bool {
	return header[1] == 0 && header[0]&vnetNeedsChecksum == 0
}

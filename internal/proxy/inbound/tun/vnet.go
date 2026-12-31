package tun

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/xmapst/xtun/internal/network/mipstack"
)

const (
	vnetHeaderSize    = 10
	vnetNeedsChecksum = 1
	vnetGSOTCPv4      = 1
	vnetGSOTCPv6      = 4

	// 一个包头和七段载荷都可放入 unix.Writev 在栈上分配的 iovec 数组。
	vnetMaxSegments = 7
)

var (
	errVnetUnavailable = errors.New("unsupported TUN virtio header")
	errVnetPacket      = errors.New("invalid TUN virtio packet")
)

// vnetDevice 支持一个读循环和一个写循环。readv 和 writev 每次传输一帧，
// RawConn 让 Go 的网络轮询器继续负责取消和文件描述符的生命周期。
type vnetDevice struct {
	raw            syscall.RawConn
	readErr        error
	writeErr       error
	file           *os.File
	read           func(uintptr) bool
	write          func(uintptr) bool
	groupVectors   [1 + vnetMaxSegments][]byte
	readPayload    []byte
	writeVectors   [][]byte
	readCount      int
	writeCount     int
	plainFrame     [vnetHeaderSize + 2048]byte
	groupHeader    [vnetHeaderSize + 40 + 60]byte
	readHeader     [vnetHeaderSize]byte
	plainHeader    [vnetHeaderSize]byte
	tcpGSORejected bool
	udpGSORejected bool
}

// Close 关闭 TUN 设备文件。
func (d *vnetDevice) Close() error { return d.file.Close() }

func (d *vnetDevice) rawRead(fd uintptr) bool {
	for {
		d.readCount, d.readErr = unix.Readv(int(fd), [][]byte{d.readHeader[:], d.readPayload})
		if d.readErr != unix.EINTR {
			return d.readErr != unix.EAGAIN
		}
	}
}

// Read 读取下一个可交给协议栈的 IP 包。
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

// Write 将带有虚拟网络设备头的 IP 包写回 TUN。
func (d *vnetDevice) Write(packet []byte) (int, error) {
	// 小包通过可复用的连续缓冲区直接写入文件，大包使用分散 I/O 以减少复制。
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

// vnetSegment 描述可共享 GSO 包头的 TCP 段或 UDP 数据报。
type vnetSegment struct {
	ip, transport, payload []byte
	sequence               uint32
	protocol               byte
	push                   bool
}

func (s vnetSegment) follows(prev vnetSegment) bool {
	if s.protocol != prev.protocol || len(s.ip) != len(prev.ip) {
		return false
	}
	if len(s.ip) == 20 {
		if s.ip[1] != prev.ip[1] || s.ip[8] != prev.ip[8] || !bytes.Equal(s.ip[12:], prev.ip[12:]) {
			return false
		}
		if s.protocol == mipstack.ProtocolUDP {
			// 分段后的 IPv4 ID 依次递增，DF 位由首包决定。
			if s.ip[6] != prev.ip[6] || binary.BigEndian.Uint16(s.ip[4:6]) != binary.BigEndian.Uint16(prev.ip[4:6])+1 {
				return false
			}
		}
	} else if !bytes.Equal(s.ip[:4], prev.ip[:4]) || !bytes.Equal(s.ip[7:], prev.ip[7:]) {
		return false
	}
	if !bytes.Equal(s.transport[:4], prev.transport[:4]) {
		return false
	}
	if s.protocol == mipstack.ProtocolUDP {
		return true
	}
	return s.sequence == prev.sequence+uint32(len(prev.payload)) && s.transport[12] == prev.transport[12] &&
		bytes.Equal(s.transport[8:12], prev.transport[8:12]) && bytes.Equal(s.transport[14:16], prev.transport[14:16]) &&
		bytes.Equal(s.transport[18:], prev.transport[18:])
}

func (d *vnetDevice) writePackets(packets [][]byte) error {
	for len(packets) > 0 {
		count, err := d.writeGroup(packets)
		if err != nil {
			return err
		}
		if count == 0 {
			if _, err := d.Write(packets[0]); err != nil {
				return err
			}
			count = 1
		}
		packets = packets[count:]
	}
	return nil
}

// writeGroup 合并同一流中已排队的相邻报文，末段可以较短。返回 0 表示应逐包写入。
func (d *vnetDevice) writeGroup(packets [][]byte) (int, error) {
	if len(packets) < 2 {
		return 0, nil
	}
	first, ok := parseVnetSegment(packets[0])
	if !ok {
		return 0, nil
	}
	rejected := &d.tcpGSORejected
	if first.protocol == mipstack.ProtocolUDP {
		rejected = &d.udpGSORejected
	}
	if *rejected {
		return 0, nil
	}
	count := 1
	payloadSize := len(first.payload)
	last := first
	for count < min(len(packets), vnetMaxSegments) && !last.push && len(last.payload) == len(first.payload) {
		next, ok := parseVnetSegment(packets[count])
		if !ok || len(next.payload) > len(first.payload) ||
			len(first.ip)+len(first.transport)+payloadSize+len(next.payload) > 65535 || !next.follows(last) {
			break
		}
		count++
		d.groupVectors[count] = next.payload
		payloadSize += len(next.payload)
		last = next
	}
	if count == 1 {
		return 0, nil
	}
	err := d.writeSegmentedFrame(first, last.push, count, payloadSize)
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) {
		// 旧内核可能只支持 TCP GSO。该协议从当前帧起改用单包写入。
		*rejected = true
		return 0, nil
	}
	return count, err
}

func (d *vnetDevice) writeSegmentedFrame(first vnetSegment, push bool, count, payloadSize int) error {
	headerSize := len(first.ip) + len(first.transport)
	header := d.groupHeader[:vnetHeaderSize+headerSize]
	vnet := header[:vnetHeaderSize]
	vnet[0] = vnetNeedsChecksum
	binary.LittleEndian.PutUint16(vnet[2:4], uint16(headerSize))
	binary.LittleEndian.PutUint16(vnet[4:6], uint16(len(first.payload)))
	binary.LittleEndian.PutUint16(vnet[6:8], uint16(len(first.ip)))
	ip := header[vnetHeaderSize : vnetHeaderSize+len(first.ip)]
	transport := header[vnetHeaderSize+len(first.ip):]
	copy(ip, first.ip)
	copy(transport, first.transport)
	length := uint16(len(transport) + payloadSize)
	checksumOffset := 16
	if first.protocol == mipstack.ProtocolUDP {
		vnet[1] = unix.VIRTIO_NET_HDR_GSO_UDP_L4
		checksumOffset = 6
		binary.BigEndian.PutUint16(transport[4:6], length)
	} else {
		vnet[1] = vnetGSOTCPv4
		if len(ip) == 40 {
			vnet[1] = vnetGSOTCPv6
		}
		if push {
			transport[13] |= mipstack.TCPFlagPSH
		}
	}
	binary.LittleEndian.PutUint16(vnet[8:10], uint16(checksumOffset))
	lengthHigh, lengthLow := byte(length>>8), byte(length)
	var seed uint16
	if len(ip) == 20 {
		binary.BigEndian.PutUint16(ip[2:4], uint16(headerSize+payloadSize))
		ip[10], ip[11] = 0, 0
		binary.BigEndian.PutUint16(ip[10:12], mipstack.InternetChecksum(ip))
		seed = ^mipstack.InternetChecksumParts(ip[12:], []byte{0, first.protocol, lengthHigh, lengthLow})
	} else {
		binary.BigEndian.PutUint16(ip[4:6], length)
		seed = ^mipstack.InternetChecksumParts(ip[8:], []byte{0, 0, lengthHigh, lengthLow, 0, 0, first.protocol})
	}
	binary.BigEndian.PutUint16(transport[checksumOffset:], seed)
	d.groupVectors[0], d.groupVectors[1] = header, first.payload
	err := d.writeFrame(d.groupVectors[:1+count], vnetHeaderSize+headerSize+payloadSize)
	clear(d.groupVectors[1 : 1+count])
	return err
}

// readPacket 使用调用方预留的包头空间直接读取设备，并返回原始报文切片。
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

// validVnetInput 校验内核传来的 virtio-net 包头。mipstack 仍会验证 IP 报文校验和。
func (d *vnetDevice) validVnetInput(header []byte) bool {
	return header[1] == 0 && header[0]&vnetNeedsChecksum == 0
}

func configureVnetHeader(fd int) error {
	if err := unix.IoctlSetPointerInt(fd, unix.TUNSETVNETHDRSZ, vnetHeaderSize); err != nil {
		return err
	}
	if err := unix.IoctlSetPointerInt(fd, unix.TUNSETVNETLE, 1); err != nil {
		return err
	}
	// 批量发送仅用于用户态写入内核。每次读取仍返回一个校验和已计算的完整报文。
	return unix.IoctlSetInt(fd, unix.TUNSETOFFLOAD, 0)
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

func parseVnetSegment(packet []byte) (vnetSegment, bool) {
	if len(packet) <= 28 {
		return vnetSegment{}, false
	}
	var ipSize int
	var protocol byte
	switch packet[0] >> 4 {
	case 4:
		if packet[0] != 0x45 || binary.BigEndian.Uint16(packet[2:4]) != uint16(len(packet)) ||
			binary.BigEndian.Uint16(packet[6:8])&^uint16(0x4000) != 0 {
			return vnetSegment{}, false
		}
		ipSize, protocol = 20, packet[9]
		if protocol == mipstack.ProtocolTCP && binary.BigEndian.Uint32(packet[4:8]) != 0x4000 {
			return vnetSegment{}, false
		}
	case 6:
		if len(packet) <= 48 || binary.BigEndian.Uint16(packet[4:6]) != uint16(len(packet)-40) {
			return vnetSegment{}, false
		}
		ipSize, protocol = 40, packet[6]
	default:
		return vnetSegment{}, false
	}
	data := packet[ipSize:]
	if protocol == mipstack.ProtocolUDP {
		if int(binary.BigEndian.Uint16(data[4:6])) != len(data) || binary.BigEndian.Uint16(data[6:8]) == 0 {
			return vnetSegment{}, false
		}
		return vnetSegment{ip: packet[:ipSize], protocol: protocol, transport: data[:8], payload: data[8:]}, true
	}
	if protocol != mipstack.ProtocolTCP || len(data) <= 20 {
		return vnetSegment{}, false
	}
	tcpSize := int(data[12]>>4) * 4
	if tcpSize < 20 || tcpSize >= len(data) || data[12]&0x0f != 0 ||
		data[13]&^byte(mipstack.TCPFlagPSH) != mipstack.TCPFlagACK || data[18]|data[19] != 0 {
		return vnetSegment{}, false
	}
	return vnetSegment{
		ip: packet[:ipSize], protocol: protocol, transport: data[:tcpSize], payload: data[tcpSize:],
		sequence: binary.BigEndian.Uint32(data[4:8]), push: data[13]&mipstack.TCPFlagPSH != 0,
	}, true
}

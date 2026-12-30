package mipstack

import (
	"errors"
	"io"
	"os"
)

// deviceBatchSize is the maximum number of packets consumed by one output call.
const deviceBatchSize = 64

// MTU returns the current link MTU.
func (s *Stack) MTU() (int, error) { return s.network.Load().mtu, nil }

// Name returns the stable packet-device implementation name.
func (s *Stack) Name() (string, error) { return "mihomo IP stack", nil }

// BatchSize reports the maximum number of packets per Read or WritePacketsTo.
// Write accepts larger batches so Stack remains compatible with composite
// packet devices whose network side has a larger batch size.
func (s *Stack) BatchSize() int { return deviceBatchSize }

// WritePacketsTo passes up to BatchSize complete outbound packets to a
// packet-oriented writer. It waits for the first packet, then consumes queued
// packets without waiting for further input. Each Write receives one packet;
// the writer must follow the io.Writer contract and consume it synchronously.
// The returned count covers complete writes. A failed write consumes its
// packet and leaves later packets queued. Close wakes a call waiting for a
// packet; the caller is responsible for interrupting a blocked writer.
func (s *Stack) WritePacketsTo(writer io.Writer) (int, error) {
	if err := s.ready(); err != nil {
		if errors.Is(err, ErrClosed) {
			return 0, os.ErrClosed
		}
		return 0, err
	}
	entry, ok := s.outbound.dequeue(s.closeCh)
	if !ok {
		return 0, os.ErrClosed
	}
	for count := 0; ; {
		if err := s.writeDevicePacket(writer, entry); err != nil {
			return count, err
		}
		count++
		if count == deviceBatchSize {
			return count, nil
		}
		entry, ok = s.outbound.tryDequeue()
		if !ok {
			return count, nil
		}
	}
}

func (s *Stack) writeDevicePacket(writer io.Writer, entry packetQueueEntry) error {
	defer s.releaseDevicePacket(entry)
	n, err := writer.Write(entry.packet)
	if err == nil && n != len(entry.packet) {
		return io.ErrShortWrite
	}
	return err
}

// WritePacketBatchTo waits for an outbound packet and collects up to BatchSize
// queued packets into scratch. The callback may read the borrowed packets
// until it returns. The stack consumes the batch even if the callback returns
// an error. Close wakes a call waiting for packets; the caller is responsible
// for interrupting a blocked callback.
func (s *Stack) WritePacketBatchTo(scratch [][]byte, write func([][]byte) error) error {
	if err := s.ready(); err != nil {
		if errors.Is(err, ErrClosed) {
			return os.ErrClosed
		}
		return err
	}
	limit := min(len(scratch), deviceBatchSize)
	if limit == 0 {
		return errors.New("mipstack: WritePacketBatchTo requires scratch space")
	}
	var entries [deviceBatchSize]packetQueueEntry
	queue := &s.outbound
	count := queue.scheduler.dequeueBatch(s.closeCh, entries[:limit])
	if count == 0 {
		return os.ErrClosed
	}
	for index, entry := range entries[:count] {
		scratch[index] = entry.packet
	}
	defer func() {
		clear(scratch[:count])
		for _, entry := range entries[:count] {
			// A selected packet still occupies its device slot while the
			// writer is blocked. Only now may TCP's loss timers treat it as
			// having departed the local output queue.
			if queue.depart(entry.slot) {
				queue.completeDeparture(entry.slot)
			}
			s.releaseDevicePacket(entry)
		}
	}()
	return write(scratch[:count])
}

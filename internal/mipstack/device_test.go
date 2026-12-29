package mipstack

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"
)

type packetTestWriter func([]byte) (int, error)

func (write packetTestWriter) Write(packet []byte) (int, error) { return write(packet) }

func TestWritePacketsToStopsAtShortPacket(t *testing.T) {
	stack, err := New(Config{Promiscuous: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stack.Close() })
	if err = stack.Start(); err != nil {
		t.Fatal(err)
	}
	packets := [][]byte{[]byte("first"), []byte("short"), []byte("remaining")}
	for _, packet := range packets {
		slot, ok := stack.outbound.tryReserve()
		if !ok || !stack.outbound.enqueueReservedPacketForFlow(slot, packet, false, outputFlowKey{tcp: 1}, false) {
			t.Fatal("could not queue test packet")
		}
	}
	writes := 0
	count, err := stack.WritePacketsTo(packetTestWriter(func(packet []byte) (int, error) {
		if writes >= 2 || !bytes.Equal(packet, packets[writes]) {
			t.Fatalf("unexpected packet in write %d: %q", writes, packet)
		}
		writes++
		if writes == 2 {
			return len(packet) - 1, nil
		}
		return len(packet), nil
	}))
	if count != 1 || !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("WritePacketsTo = %d, %v; want 1, io.ErrShortWrite", count, err)
	}
	var remaining bytes.Buffer
	if count, err = stack.WritePacketsTo(&remaining); count != 1 || err != nil || remaining.String() != "remaining" {
		t.Fatalf("next WritePacketsTo = %d, %v, %q", count, err, remaining.String())
	}
	if slots := len(stack.outbound.free); slots != cap(stack.outbound.free) {
		t.Fatalf("returned slots = %d, want %d", slots, cap(stack.outbound.free))
	}
	if err = stack.Close(); err != nil {
		t.Fatal(err)
	}
	if count, err = stack.WritePacketsTo(io.Discard); count != 0 || !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed WritePacketsTo = %d, %v; want 0, os.ErrClosed", count, err)
	}
}

func TestWritePacketBatchRetainsTicketsUntilWriteReturns(t *testing.T) {
	stack, err := New(Config{Promiscuous: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stack.Close() })
	if err = stack.Start(); err != nil {
		t.Fatal(err)
	}
	var tickets [3]packetQueueTicket
	for index := range tickets {
		slot, ok := stack.outbound.tryReserve()
		if !ok {
			t.Fatal("could not reserve output slot")
		}
		ticket, ok := stack.outbound.enqueueReservedTCP(slot, []byte{byte(index)}, false, 1, false)
		if !ok {
			t.Fatal("could not publish packet")
		}
		tickets[index] = ticket
	}
	var scratch [2][]byte
	writeErr := errors.New("test device write failure")
	err = stack.WritePacketBatchTo(scratch[:], func(packets [][]byte) error {
		if len(packets) != 2 || packets[0][0] != 0 || packets[1][0] != 1 {
			t.Fatalf("unexpected scheduled batch %v", packets)
		}
		for _, ticket := range tickets {
			if !ticket.pending(stack) {
				t.Fatal("packet departed before the device completed its batch")
			}
		}
		return writeErr
	})
	if !errors.Is(err, writeErr) {
		t.Fatalf("WritePacketBatchTo = %v, want %v", err, writeErr)
	}
	if tickets[0].pending(stack) || tickets[1].pending(stack) || !tickets[2].pending(stack) {
		t.Fatal("departure did not match the consumed batch")
	}
	if scratch[0] != nil || scratch[1] != nil {
		t.Fatal("batch retained output storage")
	}
	if n, err := stack.WritePacketsTo(io.Discard); n != 1 || err != nil {
		t.Fatalf("WritePacketsTo = %d, %v", n, err)
	}
	if slots := len(stack.outbound.free); slots != cap(stack.outbound.free) {
		t.Fatalf("returned slots = %d, want %d", slots, cap(stack.outbound.free))
	}
}

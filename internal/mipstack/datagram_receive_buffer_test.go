package mipstack

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

func TestDatagramSocketDeadlineReusesLiveTimer(t *testing.T) {
	var deadline datagramSocketDeadline
	defer deadline.stop()

	future := time.Now().Add(time.Hour)
	deadline.set(future)
	state := deadline.state.Load()
	timer := state.timer
	deadline.set(future.Add(time.Hour))
	if deadline.state.Load() != state || state.timer != timer {
		t.Fatal("updating a future deadline replaced its open generation or timer")
	}
	deadline.set(time.Now().Add(10 * time.Millisecond))
	select {
	case <-state.done:
	case <-time.After(time.Second):
		t.Fatal("rearmed datagram deadline did not expire")
	}
	deadline.set(future)
	if next := deadline.state.Load(); next == state || next.timer == timer {
		t.Fatal("rearming an expired datagram deadline reused its closed generation")
	}
}

func TestDatagramReceiveBufferCacheBoundAndClose(t *testing.T) {
	var cache datagramReceiveBufferCache
	for size := 64; size <= datagramReusablePayloadLimit; size *= 2 {
		for range datagramReceiveBufferBudget/size + 1 {
			cache.release(make([]byte, size))
		}
		if cache.bytes > datagramReceiveBufferBudget {
			t.Fatalf("idle payload bytes = %d, want at most %d", cache.bytes, datagramReceiveBufferBudget)
		}
	}
	cache.close()
	cache.release(make([]byte, 1536))
	if cache.bytes != 0 || len(cache.buffers[5]) != 0 {
		t.Fatal("closed cache retained a payload")
	}
}

func TestUDPReceiveCacheWrapAndReuse(t *testing.T) {
	local := netip.MustParseAddr("192.0.2.253")
	remote := netip.MustParseAddrPort("198.51.100.253:5353")
	stack, err := New(Config{LocalAddresses: []netip.Prefix{netip.PrefixFrom(local, 32)}})
	if err != nil {
		t.Fatal(err)
	}
	defer stack.Close()
	first := newUDPConn(stack, "udp4", 5300, false, local, remote, datagramSocketOptionSet{})
	second := newUDPConn(stack, "udp4", 5301, false, local, remote, datagramSocketOptionSet{})
	defer first.closeFromStack()
	defer second.closeFromStack()

	payload := bytes.Repeat([]byte{1}, 1200)
	receive := make([]byte, len(payload))
	enqueue := func(connection *UDPConn, start, end int) {
		for value := start; value < end; value++ {
			payload[0] = byte(value)
			connection.enqueue(payload, remote, local, ipPacketOptions{})
		}
	}
	checkRead := func(connection *UDPConn, start, end int) {
		t.Helper()
		for value := start; value < end; value++ {
			n, _, _, _, _, readErr := connection.readDatagram(receive, nil)
			if n != len(payload) || readErr != nil || receive[0] != byte(value) || !bytes.Equal(receive[1:], payload[1:]) {
				t.Fatalf("reading datagram %d = %d bytes, %v, prefix %d", value, n, readErr, receive[0])
			}
		}
	}
	enqueue(first, 0, 16)
	checkRead(first, 0, 8)
	enqueue(first, 16, 25)
	firstBacking := first.receive.values[:cap(first.receive.values)]
	checkRead(first, 8, 25)
	if cap(first.receive.values) > datagramQueueRetain {
		t.Fatal("drained socket retained burst ring metadata")
	}
	enqueue(second, 25, 42)
	secondBacking := second.receive.values[:cap(second.receive.values)]
	if &secondBacking[0] != &firstBacking[0] {
		t.Fatal("a second socket did not reuse the drained ring")
	}
	checkRead(second, 25, 42)

	if allocations := testing.AllocsPerRun(10, func() {
		enqueue(second, 0, 32)
		checkRead(second, 0, 32)
	}); allocations != 0 {
		t.Fatalf("warmed 32-datagram bursts allocated %.2f times per burst", allocations)
	}
	for value := 0; value < 2; value++ {
		enqueue(second, value, value+1)
		checkRead(second, value, value+1)
	}
	if cap(second.receive.values) == 0 || cap(second.receive.values) > datagramQueueRetain {
		t.Fatal("isolated datagrams continued to borrow burst ring storage")
	}
}

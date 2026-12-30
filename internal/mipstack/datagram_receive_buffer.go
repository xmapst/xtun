package mipstack

import "sync"

// datagramReceiveBufferCache shares buffers from drained bursts without charging
// idle datagram sockets for an entire burst.
type datagramReceiveBufferCache struct {
	mu       sync.Mutex
	buffers  [7][][]byte
	bytes    int
	closed   bool
	queues   datagramQueueCache[udpDatagram]
	ipQueues datagramQueueCache[ipDatagram]
}

func (c *datagramReceiveBufferCache) acquire(size int) []byte {
	index, capacity := datagramReceiveBufferClass(size)
	if index >= 0 {
		c.mu.Lock()
		buffers := c.buffers[index]
		last := len(buffers) - 1
		if last >= 0 {
			buffer := buffers[last]
			buffers[last] = nil
			c.buffers[index] = buffers[:last]
			c.bytes -= capacity
			c.mu.Unlock()
			return buffer[:size]
		}
		c.mu.Unlock()
	}
	return make([]byte, size, capacity)
}

func (c *datagramReceiveBufferCache) release(buffer []byte) {
	capacity := cap(buffer)
	if capacity == 0 || capacity > datagramReusablePayloadLimit {
		return
	}
	index, class := datagramReceiveBufferClass(capacity)
	if capacity != class {
		return
	}
	c.mu.Lock()
	if !c.closed && c.bytes <= datagramReceiveBufferBudget-capacity {
		c.buffers[index] = append(c.buffers[index], buffer[:0])
		c.bytes += capacity
	}
	c.mu.Unlock()
}

// recycle keeps the largest common-size buffer at the socket and shares the
// surplus. The caller serializes access to the socket's spare.
func (c *datagramReceiveBufferCache) recycle(buffer []byte, spare *[]byte) {
	if cap(buffer) > datagramReusablePayloadLimit {
		return
	}
	if cap(buffer) > cap(*spare) {
		buffer, *spare = *spare, buffer[:0]
	}
	c.release(buffer)
}

func (c *datagramReceiveBufferCache) close() {
	c.mu.Lock()
	clear(c.buffers[:])
	c.bytes = 0
	c.closed = true
	c.mu.Unlock()
	c.queues.close()
	c.ipQueues.close()
}

const (
	datagramQueueSmallestCached = 16
	datagramQueueLargestCached  = 128
)

// datagramQueueCache recycles bounded ring backing between hot datagram
// sockets, keeping the per-socket idle queue bound unchanged.
type datagramQueueCache[T any] struct {
	mu     sync.Mutex
	blocks [3][][]T
	closed bool
}

func (c *datagramQueueCache[T]) acquire(size int) []T {
	index, capacity := datagramQueueCacheClass(size + 1)
	c.mu.Lock()
	blocks := c.blocks[index]
	last := len(blocks) - 1
	if last >= 0 {
		block := blocks[last]
		blocks[last] = nil
		c.blocks[index] = blocks[:last]
		c.mu.Unlock()
		return block[:size]
	}
	c.mu.Unlock()
	return make([]T, size, capacity)
}

func (c *datagramQueueCache[T]) release(values []T) {
	capacity := cap(values)
	index, class := datagramQueueCacheClass(capacity)
	if capacity != class {
		return
	}
	c.mu.Lock()
	if !c.closed && len(c.blocks[index]) < 4 {
		clear(values)
		c.blocks[index] = append(c.blocks[index], values[:0])
	}
	c.mu.Unlock()
}

func (c *datagramQueueCache[T]) close() {
	c.mu.Lock()
	clear(c.blocks[:])
	c.closed = true
	c.mu.Unlock()
}

// datagramReceiveBufferClass maps small payloads to bounded size classes.
func datagramReceiveBufferClass(size int) (index, capacity int) {
	switch {
	case size <= 64:
		return 0, 64
	case size <= 128:
		return 1, 128
	case size <= 256:
		return 2, 256
	case size <= 512:
		return 3, 512
	case size <= 1024:
		return 4, 1024
	case size <= 1536:
		return 5, 1536
	case size <= datagramReusablePayloadLimit:
		return 6, datagramReusablePayloadLimit
	default:
		return -1, size
	}
}

func datagramQueueCacheClass(size int) (index, capacity int) {
	switch {
	case size <= datagramQueueSmallestCached:
		return 0, datagramQueueSmallestCached
	case size <= 64:
		return 1, 64
	default:
		return 2, datagramQueueLargestCached
	}
}

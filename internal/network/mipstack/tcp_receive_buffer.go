package mipstack

import "sync"

// tcpReceiveBufferCache recycles common-MTU payload allocations after the
// application has finished copying them. Each stack keeps a bounded working
// set so an idle or closed connection does not pin an entire burst.
type tcpReceiveBufferCache struct {
	mu      sync.Mutex
	buffers [][]byte
	closed  bool
}

const tcpSharedReceivePayloadMinimum = 1024

func (c *tcpReceiveBufferCache) acquire(size int) []byte {
	if c != nil && size >= tcpSharedReceivePayloadMinimum && size <= tcpReusableReceivePayloadLimit {
		c.mu.Lock()
		last := len(c.buffers) - 1
		if last >= 0 {
			buffer := c.buffers[last]
			c.buffers[last] = nil
			c.buffers = c.buffers[:last]
			c.mu.Unlock()
			if cap(buffer) >= size {
				return buffer[:size]
			}
		} else {
			c.mu.Unlock()
		}
	}
	return make([]byte, size)
}

func (c *tcpReceiveBufferCache) release(payloads [][]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	for _, payload := range payloads {
		if len(c.buffers) == tcpReceiveBufferCacheSlots {
			return
		}
		if cap(payload) >= tcpSharedReceivePayloadMinimum && cap(payload) <= tcpReusableReceivePayloadLimit {
			c.buffers = append(c.buffers, payload[:0])
		}
	}
}

func (c *tcpReceiveBufferCache) close() {
	c.mu.Lock()
	c.buffers = nil
	c.closed = true
	c.mu.Unlock()
}

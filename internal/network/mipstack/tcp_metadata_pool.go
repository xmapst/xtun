package mipstack

import "math/bits"

const (
	tcpMetadataMinimumShift = 4
	tcpMetadataClassCount   = 6
	tcpMetadataMaximum      = 1 << (tcpMetadataMinimumShift + tcpMetadataClassCount - 1)
)

// tcpMetadataPool shares bounded storage for busy flows. Queues release large
// backing arrays when they drain, so idle connections retain only small local
// arrays. The caller clears any live entries containing pointers before release.
type tcpMetadataPool[T any] [tcpMetadataClassCount]chan []T

// acquire returns an array with length size and space for at least one more
// entry. Exact capacity classes keep release constant-time.
func (p *tcpMetadataPool[T]) acquire(size int) []T {
	index := max(0, bits.Len(uint(size))-tcpMetadataMinimumShift)
	if index < len(p) {
		select {
		case block := <-p[index]:
			return block[:size]
		default:
			return make([]T, size, 1<<(tcpMetadataMinimumShift+index))
		}
	}
	return make([]T, size, size+size/2)
}

// tryAcquire borrows an already cached array of the given exact size. It lets
// a queue resume a previous burst without allocating for a returning flow.
func (p *tcpMetadataPool[T]) tryAcquire(capacity int) []T {
	index := bits.Len(uint(capacity)) - 1 - tcpMetadataMinimumShift
	select {
	case block := <-p[index]:
		return block
	default:
		return nil
	}
}

func (p *tcpMetadataPool[T]) release(block []T) {
	capacity := cap(block)
	if capacity < 1<<tcpMetadataMinimumShift || capacity > tcpMetadataMaximum || capacity&(capacity-1) != 0 {
		return
	}
	index := bits.Len(uint(capacity)) - 1 - tcpMetadataMinimumShift
	select {
	case p[index] <- block[:0]:
	default:
	}
}

func newTCPMetadataPool[T any](minimum int) tcpMetadataPool[T] {
	var pool tcpMetadataPool[T]
	for index, slots := range [...]int{4, 8, 4, 2, 1, 1} {
		if 1<<(tcpMetadataMinimumShift+index) >= minimum {
			pool[index] = make(chan []T, slots)
		}
	}
	return pool
}

var (
	tcpLargeInboundMetadata = newTCPMetadataPool[tcpSegment](2 * tcpMetadataQueueBurst)
	tcpLargeReadMetadata    = newTCPMetadataPool[[]byte](2 * tcpReadChunkRetain)
	tcpOutstandingMetadata  = newTCPMetadataPool[sentTCPSegment](tcpInitialOutstandingCapacity)
)

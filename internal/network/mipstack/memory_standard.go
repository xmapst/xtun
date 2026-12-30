//go:build !with_low_memory

package mipstack

const (
	// Absorb about 9 ms of MTU-sized packets at 2.5 Gbit/s while the
	// embedding link writer is descheduled.
	outboundPacketQueue = 2048
	// tcpFitSmallSendSpare preserves ordinary send-spare reuse when disabled.
	tcpFitSmallSendSpare = false
	// tcpReadChunkRetain keeps metadata for a modest receive burst after it
	// drains without retaining the payload backing or a multi-megabyte array of
	// slice headers on an idle connection.
	tcpReadChunkRetain = 64
	// tcpReceiveBufferCacheSlots keeps a full bulk receive burst of common-MTU
	// payloads in the lazy stack-wide working set.
	tcpReceiveBufferCacheSlots = 512
	// tcpSendChunkInitial bounds the unused backing retained by an idle
	// connection after a small write. Later chunks in the same live send window
	// use tcpSendChunkMinimum so packet construction remains scatter-bounded.
	tcpSendChunkInitial = 2 * 1024
	// tcpReusableSendChunkLimit retains only a modest acknowledged send chunk.
	// Larger chunks are released so a completed bulk transfer does not pin its
	// former window.
	tcpReusableSendChunkLimit = 32 * 1024
	// tcpStreamSendCacheSlots bounds the shared ReadFrom reserve to 512 KiB.
	tcpStreamSendCacheSlots = 16
	// udpDefaultReceiveCapacity bounds retained payload and queue metadata per
	// socket unless the application selects another value.
	udpDefaultReceiveCapacity = 4 * 1024 * 1024
	// datagramReceiveBufferBudget bounds idle UDP and raw IP payload storage.
	datagramReceiveBufferBudget = 256 * 1024
)

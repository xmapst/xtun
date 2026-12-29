//go:build !purego && !race && !msan && !asan

package mipstack

func checksumBulk(data []byte) uint32 {
	var sum uint64
	for len(data) > checksumBlockSize {
		sum += uint64(checksumBlocksSSE2(data[:checksumBlockSize]))
		sum = sum&0xffff + sum>>16
		data = data[checksumBlockSize:]
	}
	blockBytes := len(data) &^ 63
	if blockBytes != 0 {
		sum += uint64(checksumBlocksSSE2(data[:blockBytes]))
	}
	return checksumSumTail(data[blockBytes:], sum)
}

// checksumBlocksSSE2 sums little-endian 16-bit words in a nonempty block
// whose length is a multiple of 64 and at most checksumBlockSize.
//
//go:noescape
func checksumBlocksSSE2(data []byte) uint32

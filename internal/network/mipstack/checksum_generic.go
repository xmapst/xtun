//go:build !amd64 || purego || race || msan || asan

package mipstack

import "encoding/binary"

func checksumBulk(data []byte) uint32 {
	var sum uint64
	for len(data) > checksumBlockSize {
		sum += checksumWords(data[:checksumBlockSize])
		sum = sum&0xffff + sum>>16
		data = data[checksumBlockSize:]
	}
	blockBytes := len(data) &^ 31
	sum += checksumWords(data[:blockBytes])
	return checksumSumTail(data[blockBytes:], sum)
}

// checksumWords accumulates a bounded block in parallel native-order sums.
// Its length is a multiple of 32 and at most checksumBlockSize.
func checksumWords(data []byte) uint64 {
	var a, b, c, d uint64
	for len(data) >= 32 {
		word0 := binary.NativeEndian.Uint64(data[:8])
		word1 := binary.NativeEndian.Uint64(data[8:16])
		word2 := binary.NativeEndian.Uint64(data[16:24])
		word3 := binary.NativeEndian.Uint64(data[24:32])
		a += word0>>32 + word0&0xffffffff
		b += word1>>32 + word1&0xffffffff
		c += word2>>32 + word2&0xffffffff
		d += word3>>32 + word3&0xffffffff
		data = data[32:]
	}
	return a + b + c + d
}

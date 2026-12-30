//go:build !purego && !race && !msan && !asan

#include "textflag.h"

// Toggle each word's sign bit, turning an unsigned word into its signed
// value minus 0x8000. PMADDWL sums adjacent words using signed arithmetic.
// For at most 64 KiB the bias (len/2)*0x8000 and the unadjusted unsigned
// result both fit in 32 bits. The caller handles the remaining bytes.
TEXT ·checksumBlocksSSE2(SB), NOSPLIT, $0-28
	MOVQ data_base+0(FP), SI
	MOVQ data_len+8(FP), CX
	MOVL CX, AX
	SHLL $14, AX

	PCMPEQW X0, X0
	PSRLW $15, X0
	MOVOU X0, X1
	PSLLW $15, X1

	PXOR X2, X2
	PXOR X3, X3
	PXOR X4, X4
	PXOR X5, X5
loop:
	MOVOU 0(SI), X6
	MOVOU 16(SI), X7
	MOVOU 32(SI), X8
	MOVOU 48(SI), X9
	PXOR X1, X6
	PXOR X1, X7
	PXOR X1, X8
	PXOR X1, X9
	PMADDWL X0, X6
	PMADDWL X0, X7
	PMADDWL X0, X8
	PMADDWL X0, X9
	PADDL X6, X2
	PADDL X7, X3
	PADDL X8, X4
	PADDL X9, X5

	ADDQ $64, SI
	SUBQ $64, CX
	JNZ loop

	PADDL X3, X2
	PADDL X5, X4
	PADDL X4, X2
	PSHUFL $0x4e, X2, X3
	PADDL X3, X2
	PSHUFL $0xb1, X2, X3
	PADDL X3, X2
	MOVL X2, DX
	ADDL DX, AX
	MOVL AX, ret+24(FP)
	RET

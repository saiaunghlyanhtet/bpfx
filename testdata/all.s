# Every instruction form bpfx decodes. Assembled with llvm-mc (see Makefile);
# the llvm-objdump listing of the result is the golden file all.objdump.
	.text
	# ALU64, imm and register
	r1 = 5
	r1 = r2
	r1 += 5
	r1 += r2
	r1 -= 5
	r1 -= r2
	r1 *= 5
	r1 *= r2
	r1 /= 5
	r1 /= r2
	r1 s/= 5
	r1 s/= r2
	r1 |= 5
	r1 |= r2
	r1 &= 5
	r1 &= r2
	r1 <<= 5
	r1 <<= r2
	r1 >>= 5
	r1 >>= r2
	r1 = -r1
	r1 %= 5
	r1 %= r2
	r1 s%= 5
	r1 s%= r2
	r1 ^= 5
	r1 ^= r2
	r1 s>>= 5
	r1 s>>= r2
	r1 += -8
	r1 = (s8)r2
	r1 = (s16)r2
	r1 = (s32)r2
	# ALU (32-bit)
	w1 = 5
	w1 = w2
	w1 += 5
	w1 += w2
	w1 -= w2
	w1 *= 5
	w1 /= w2
	w1 s/= 5
	w1 |= w2
	w1 &= 5
	w1 <<= 5
	w1 >>= w2
	w1 = -w1
	w1 %= 5
	w1 s%= w2
	w1 ^= 5
	w1 s>>= w2
	w1 = (s8)w2
	w1 = (s16)w2
	# byte swaps
	r1 = le16 r1
	r1 = le32 r1
	r1 = le64 r1
	r1 = be16 r1
	r1 = be32 r1
	r1 = be64 r1
	r1 = bswap16 r1
	r1 = bswap32 r1
	r1 = bswap64 r1
	# loads
	w1 = *(u8 *)(r2 + 8)
	w1 = *(u16 *)(r2 + 8)
	w1 = *(u32 *)(r2 + 8)
	r1 = *(u64 *)(r2 + 8)
	w1 = *(u32 *)(r10 - 8)
	r1 = *(s8 *)(r2 + 8)
	r1 = *(s16 *)(r2 + 8)
	r1 = *(s32 *)(r2 + 8)
	# stores
	*(u8 *)(r1 + 8) = w2
	*(u16 *)(r1 + 8) = w2
	*(u32 *)(r1 + 8) = w2
	*(u64 *)(r1 + 8) = r2
	*(u64 *)(r10 - 16) = r2
	*(u8 *)(r1 + 8) = 7
	*(u16 *)(r1 + 8) = 7
	*(u32 *)(r1 + 8) = 7
	*(u64 *)(r1 + 8) = -7
	# atomics
	lock *(u32 *)(r1 + 8) += w2
	lock *(u64 *)(r1 + 8) += r2
	lock *(u64 *)(r1 + 8) |= r2
	lock *(u64 *)(r1 + 8) &= r2
	lock *(u64 *)(r1 + 8) ^= r2
	w2 = atomic_fetch_add((u32 *)(r1 + 8), w2)
	r2 = atomic_fetch_add((u64 *)(r1 + 8), r2)
	r2 = atomic_fetch_or((u64 *)(r1 + 8), r2)
	r2 = atomic_fetch_and((u64 *)(r1 + 8), r2)
	r2 = atomic_fetch_xor((u64 *)(r1 + 8), r2)
	w2 = xchg32_32(r1 + 8, w2)
	r2 = xchg_64(r1 + 8, r2)
	w0 = cmpxchg32_32(r1 + 8, w0, w2)
	r0 = cmpxchg_64(r1 + 8, r0, r2)
	# 64-bit immediate
	r1 = 0x1122334455667788 ll
	r1 = -1 ll
	# jumps, 64-bit compares
	goto +1
	if r1 == 5 goto +1
	if r1 == r2 goto +1
	if r1 > 5 goto +1
	if r1 > r2 goto +1
	if r1 >= 5 goto +1
	if r1 >= r2 goto -1
	if r1 & 5 goto +1
	if r1 & r2 goto +1
	if r1 != 5 goto +1
	if r1 != r2 goto +1
	if r1 s> -1 goto +1
	if r1 s> r2 goto +1
	if r1 s>= 5 goto +1
	if r1 s>= r2 goto +1
	if r1 < 5 goto +1
	if r1 < r2 goto +1
	if r1 <= 5 goto +1
	if r1 <= r2 goto +1
	if r1 s< 5 goto +1
	if r1 s< r2 goto +1
	if r1 s<= 5 goto +1
	if r1 s<= r2 goto +1
	# jumps, 32-bit compares
	if w1 == 5 goto +1
	if w1 != w2 goto +1
	if w1 > w2 goto +1
	if w1 s< 5 goto +1
	gotol +1
	call 26
	exit

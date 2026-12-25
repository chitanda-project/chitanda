// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package fec provides SIMD-accelerated GF(256) (polynomial 0x11D) kernels
// for Chitanda's adaptive streaming FEC:
//   - amd64: GFNI-512 (AVX-512), GFNI-256 (AVX2), AVX2, SSSE3
//   - arm64: NEON + SHA-3 EOR3, NEON
//   - fallback: pure-Go lookup table
package fec

const symLenHdr = 2

var gfExp, gfLog = func() (exp [512]byte, log [256]byte) {
	x := 1
	for i := 0; i < 255; i++ {
		exp[i] = byte(x)
		log[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11D
		}
	}
	for i := 255; i < 512; i++ {
		exp[i] = exp[i-255]
	}
	return exp, log
}()

var gfMul = func() *[256][256]byte {
	var t [256][256]byte
	for c := 1; c < 256; c++ {
		for x := 1; x < 256; x++ {
			t[c][x] = gfExp[int(gfLog[c])+int(gfLog[x])]
		}
	}
	return &t
}()

func gmul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

// MulAdd computes dst[i] ^= c * src[i] over GF(256) using the fastest vector
// kernel available on this CPU.
func MulAdd(dst, src []byte, c byte) {
	if c == 0 || len(src) == 0 {
		return
	}
	if len(dst) < len(src) {
		src = src[:len(dst)]
	}
	if c == 1 {
		for i, b := range src {
			dst[i] ^= b
		}
		return
	}
	addMul(dst[:len(src)], src, c)
}

// MulAddTable computes dst[i] ^= c * src[i] using the pure-Go lookup table
// (used for correctness checks and benchmarks).
func MulAddTable(dst, src []byte, c byte) {
	if c == 0 || len(src) == 0 {
		return
	}
	if len(dst) < len(src) {
		src = src[:len(dst)]
	}
	row := &gfMul[c]
	for i, b := range src {
		dst[i] ^= row[b]
	}
}

// Mul computes dst[i] = c * src[i] over GF(256).
func Mul(dst, src []byte, c byte) {
	if len(src) == 0 {
		return
	}
	if len(dst) < len(src) {
		src = src[:len(dst)]
	}
	if c == 0 {
		clear(dst[:len(src)])
		return
	}
	if c == 1 {
		copy(dst, src)
		return
	}
	n := 0
	if k := best; k != nil && len(src) >= k.block {
		if n = len(src); !k.tail {
			n &^= k.block - 1
		}
		k.mul(dst[:n], src[:n], c)
	}
	row := &gfMul[c]
	for i := n; i < len(src); i++ {
		dst[i] = row[src[i]]
	}
}

func addMul(dst, src []byte, c byte) {
	if c == 0 {
		return
	}
	src = src[:len(dst)]
	n := 0
	if k := best; k != nil && len(dst) >= k.block {
		if n = len(dst); !k.tail {
			n &^= k.block - 1
		}
		k.mulAdd(dst[:n], src[:n], c)
	}
	row := &gfMul[c]
	for i := n; i < len(dst); i++ {
		dst[i] ^= row[src[i]]
	}
}

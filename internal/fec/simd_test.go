package fec

import (
	"bytes"
	"math/rand/v2"
	"testing"
)

func TestSIMDKernelMatchesTable(t *testing.T) {
	t.Logf("Active GF(256) kernel: %s", Kernel())
	rng := rand.New(rand.NewPCG(7, 42))
	for _, n := range []int{1, 15, 16, 17, 31, 32, 63, 64, 127, 1380, 1452} {
		src := make([]byte, n)
		base := make([]byte, n)
		for i := range src {
			src[i] = byte(rng.Uint32())
			base[i] = byte(rng.Uint32())
		}
		for c := 0; c < 256; c++ {
			got := bytes.Clone(base)
			want := bytes.Clone(base)
			MulAdd(got, src, byte(c))
			MulAddTable(want, src, byte(c))
			if !bytes.Equal(got, want) {
				t.Fatalf("kernel=%s n=%d c=%d mismatch", Kernel(), n, c)
			}
		}
	}
}

func BenchmarkMulAddSIMD(b *testing.B) {
	dst := make([]byte, 1380)
	src := make([]byte, 1380)
	for i := range src {
		src[i] = byte(i * 37)
	}
	b.SetBytes(int64(len(src)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		MulAdd(dst, src, 0x53)
	}
}

func BenchmarkMulAddTable(b *testing.B) {
	dst := make([]byte, 1380)
	src := make([]byte, 1380)
	for i := range src {
		src[i] = byte(i * 37)
	}
	b.SetBytes(int64(len(src)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		MulAddTable(dst, src, 0x53)
	}
}

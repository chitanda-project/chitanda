package vaes

import (
	"crypto/aes"
	"crypto/cipher"
	"testing"
)

func BenchmarkAES256GCMSeal1380(b *testing.B) {
	key := make([]byte, 32)
	nonce := make([]byte, 12)
	pt := make([]byte, 1380)
	aad := []byte{1}
	dst := make([]byte, 0, len(pt)+16)

	b.Run("vaes-width-"+string(rune('0'+Width()/100)), func(b *testing.B) {
		aead, err := NewGCM(key)
		if err != nil {
			b.Fatal(err)
		}
		b.SetBytes(int64(len(pt)))
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			dst = aead.Seal(dst[:0], nonce, pt, aad)
		}
	})
	b.Run("stdlib", func(b *testing.B) {
		blk, _ := aes.NewCipher(key)
		aead, _ := cipher.NewGCM(blk)
		b.SetBytes(int64(len(pt)))
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			dst = aead.Seal(dst[:0], nonce, pt, aad)
		}
	})
}

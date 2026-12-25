package plainudp

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/violetaini/chitanda/internal/vaes"
	"golang.org/x/crypto/chacha20poly1305"
)

type Direction byte

const (
	DirClientToServer Direction = 0x01
	DirServerToClient Direction = 0x02
)

const (
	// Header: Nonce (24B random)
	HeaderSize       = 24
	MaxPacketSize    = 64 << 10 // 64KB max datagram buffer
	MaxTimestampSkew = 30 * time.Second

	SaltUDP = "MYXRAY-PLAIN-UDP-SALT-V2"
	InfoUDP = "MYXRAY-PLAIN-UDP-KEY-V2"
)

var (
	ErrPacketTooShort     = errors.New("plainudp: packet too short")
	ErrTimestampExpired   = errors.New("plainudp: timestamp out of acceptable window")
	ErrReplayDetected     = errors.New("plainudp: duplicate or replayed datagram")
	ErrDecryptionFailed   = errors.New("plainudp: AEAD packet decryption failed")
	ErrInvalidAddressType = errors.New("plainudp: unsupported SOCKS5 address type")
	ErrInvalidAddress     = errors.New("plainudp: malformed address in packet")
	ErrInvalidDirection   = errors.New("plainudp: invalid or unexpected direction")
)

var packetPool = sync.Pool{
	New: func() any {
		b := make([]byte, MaxPacketSize)
		return &b
	},
}

// DeriveDirectionalKeys derives independent 32-byte keys for Client-to-Server and Server-to-Client.
func DeriveDirectionalKeys(psk []byte) (c2sKey, s2cKey [32]byte) {
	extractor := hmac.New(sha256.New, []byte(SaltUDP))
	extractor.Write(psk)
	prk := extractor.Sum(nil)

	h1 := hmac.New(sha256.New, prk)
	h1.Write([]byte(InfoUDP))
	h1.Write([]byte("C2S"))
	copy(c2sKey[:], h1.Sum(nil))

	h2 := hmac.New(sha256.New, prk)
	h2.Write([]byte(InfoUDP))
	h2.Write([]byte("S2C"))
	copy(s2cKey[:], h2.Sum(nil))

	return c2sKey, s2cKey
}

// Codec provides bidirectional AEAD encryption and decryption.
// Default NewCodec uses XChaCha20-Poly1305 (Wire v2 compatible).
// NewCodecAES256GCM uses hardware-accelerated AES-256-GCM (Intel/AMD AVX-512/AVX2
// VAES+VPCLMULQDQ when available, otherwise stdlib AES-NI / ARMv8 Crypto).
type Codec struct {
	c2sAEAD   cipher.AEAD
	s2cAEAD   cipher.AEAD
	nonceSize int
	cipherTag string
	sequence  atomic.Uint64
}

// ActiveCipher reports the AEAD implementation used by this codec.
func (c *Codec) ActiveCipher() string { return c.cipherTag }

// NewCodec creates a persistent Codec instance holding initialized C2S and S2C XChaCha20-Poly1305 AEAD ciphers.
func NewCodec(psk []byte, serverIDs ...string) (*Codec, error) {
	if len(serverIDs) > 1 {
		return nil, errors.New("plainudp: multiple server IDs")
	}
	if len(serverIDs) == 1 && serverIDs[0] != "" {
		mac := hmac.New(sha256.New, psk)
		mac.Write([]byte("CHITANDA-PLAIN-UDP-SERVER-V3\x00"))
		mac.Write([]byte(serverIDs[0]))
		psk = mac.Sum(nil)
	}
	c2sKey, s2cKey := DeriveDirectionalKeys(psk)
	c2sAEAD, err := chacha20poly1305.NewX(c2sKey[:])
	if err != nil {
		return nil, err
	}
	s2cAEAD, err := chacha20poly1305.NewX(s2cKey[:])
	if err != nil {
		return nil, err
	}
	return &Codec{
		c2sAEAD:   c2sAEAD,
		s2cAEAD:   s2cAEAD,
		nonceSize: HeaderSize,
		cipherTag: "xchacha20-poly1305",
	}, nil
}

// NewCodecAES256GCM creates a Wire v3 Codec backed by VAES-accelerated AES-256-GCM.
// Uses a 12-byte random nonce placed in the 24-byte header slot (last 12 bytes
// random mask) so header framing stays uniform with Wire v2.
func NewCodecAES256GCM(psk []byte, serverIDs ...string) (*Codec, error) {
	if len(serverIDs) > 1 {
		return nil, errors.New("plainudp: multiple server IDs")
	}
	if len(serverIDs) == 1 && serverIDs[0] != "" {
		mac := hmac.New(sha256.New, psk)
		mac.Write([]byte("CHITANDA-PLAIN-UDP-SERVER-V3\x00"))
		mac.Write([]byte(serverIDs[0]))
		psk = mac.Sum(nil)
	}
	c2sKey, s2cKey := DeriveDirectionalKeys(psk)
	c2sAEAD, err := vaes.NewGCM(c2sKey[:])
	if err != nil {
		return nil, err
	}
	s2cAEAD, err := vaes.NewGCM(s2cKey[:])
	if err != nil {
		return nil, err
	}
	tag := "aes-256-gcm-stdlib"
	switch vaes.Width() {
	case 512:
		tag = "aes-256-gcm-vaes512"
	case 256:
		tag = "aes-256-gcm-vaes256"
	}
	return &Codec{
		c2sAEAD:   c2sAEAD,
		s2cAEAD:   s2cAEAD,
		nonceSize: 12,
		cipherTag: tag,
	}, nil
}

func (c *Codec) sealNonce(nonceBuf *[HeaderSize]byte) []byte {
	if c.nonceSize == 12 {
		return nonceBuf[:12]
	}
	return nonceBuf[:]
}

func (c *Codec) openNonce(packet []byte) []byte {
	if c.nonceSize == 12 {
		return packet[:12]
	}
	return packet[:HeaderSize]
}

// EncodePacket encrypts sessionID, target address and payload into a plain-udp datagram.
// Wire format: [24B Random Nonce] [AEAD Ciphertext + 16B Poly1305 Tag]
// Plaintext structure: [8B Timestamp] [8B Monotonic Sequence] [8B SessionID] [TargetAddress] [Payload]
func (c *Codec) EncodePacket(dst []byte, dir Direction, sessionID uint64, targetAddr string, payload []byte, now time.Time) ([]byte, error) {
	bufPtr := packetPool.Get().(*[]byte)
	defer packetPool.Put(bufPtr)

	seq := c.sequence.Add(1)
	ts := uint64(now.Unix())

	plaintext := (*bufPtr)[:0]
	var hdrBuf [24]byte
	binary.BigEndian.PutUint64(hdrBuf[0:8], ts)
	binary.BigEndian.PutUint64(hdrBuf[8:16], seq)
	binary.BigEndian.PutUint64(hdrBuf[16:24], sessionID)
	plaintext = append(plaintext, hdrBuf[:]...)

	var err error
	plaintext, err = appendTargetAddress(plaintext, targetAddr)
	if err != nil {
		return nil, err
	}
	plaintext = append(plaintext, payload...)

	var nonce [24]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, fmt.Errorf("plainudp: random nonce failed: %w", err)
	}

	ad := [1]byte{byte(dir)}

	var aead cipher.AEAD
	if dir == DirClientToServer {
		aead = c.c2sAEAD
	} else if dir == DirServerToClient {
		aead = c.s2cAEAD
	} else {
		return nil, ErrInvalidDirection
	}

	if dst == nil {
		dst = make([]byte, 0, HeaderSize+len(plaintext)+aead.Overhead())
	}
	dst = append(dst, nonce[:]...)
	dst = aead.Seal(dst, c.sealNonce(&nonce), plaintext, ad[:])

	return dst, nil
}

// DecodePacket decrypts a plain-udp datagram, authenticates via AEAD, and extracts sessionID, target address and payload.
func (c *Codec) DecodePacket(packet []byte, expectedDir Direction, now time.Time) (sessionID uint64, targetAddr string, payload []byte, timestamp uint64, seq uint64, err error) {
	// Check only the fixed fields plus ATYP before authenticating. A short
	// domain address can be smaller than IPv4; validate its length by ATYP.
	if len(packet) < HeaderSize+24+1+16 {
		return 0, "", nil, 0, 0, ErrPacketTooShort
	}

	nonce := c.openNonce(packet)
	ciphertextWithTag := packet[HeaderSize:]

	ad := [1]byte{byte(expectedDir)}

	var aead cipher.AEAD
	if expectedDir == DirClientToServer {
		aead = c.c2sAEAD
	} else if expectedDir == DirServerToClient {
		aead = c.s2cAEAD
	} else {
		return 0, "", nil, 0, 0, ErrInvalidDirection
	}

	bufPtr := packetPool.Get().(*[]byte)
	defer packetPool.Put(bufPtr)

	plaintext, err := aead.Open((*bufPtr)[:0], nonce, ciphertextWithTag, ad[:])
	if err != nil {
		return 0, "", nil, 0, 0, ErrDecryptionFailed
	}

	if len(plaintext) < 24 {
		return 0, "", nil, 0, 0, ErrPacketTooShort
	}

	timestamp = binary.BigEndian.Uint64(plaintext[0:8])
	nowSec := uint64(now.Unix())
	diff := int64(nowSec) - int64(timestamp)
	if diff < -int64(MaxTimestampSkew/time.Second) || diff > int64(MaxTimestampSkew/time.Second) {
		return 0, "", nil, timestamp, 0, ErrTimestampExpired
	}

	seq = binary.BigEndian.Uint64(plaintext[8:16])
	sessionID = binary.BigEndian.Uint64(plaintext[16:24])

	inner := plaintext[24:]
	if len(inner) >= paddedFrameOverhead && inner[0] == FramePaddedData {
		realLen := int(binary.BigEndian.Uint16(inner[1:3]))
		if paddedFrameOverhead+realLen > len(inner) {
			return sessionID, "", nil, timestamp, seq, ErrPacketTooShort
		}
		inner = inner[paddedFrameOverhead : paddedFrameOverhead+realLen]
	}

	targetAddr, rawPayload, err := decodeTargetAddress(inner)
	if err != nil {
		return sessionID, "", nil, timestamp, seq, err
	}

	// Make an owned copy of payload since bufPtr will be returned to pool
	payloadCopy := make([]byte, len(rawPayload))
	copy(payloadCopy, rawPayload)

	return sessionID, targetAddr, payloadCopy, timestamp, seq, nil
}

// DecodePacketMulti tries decrypting the packet across multiple Codecs.
// Returns the index of the codec in codecs that successfully decrypted the packet,
// along with the decoded packet fields.
func DecodePacketMulti(codecs []*Codec, packet []byte, expectedDir Direction, now time.Time) (matchedIndex int, sessionID uint64, targetAddr string, payload []byte, timestamp uint64, seq uint64, err error) {
	for i, codec := range codecs {
		if codec == nil {
			continue
		}
		sID, tAddr, pLoad, ts, sNum, err := codec.DecodePacket(packet, expectedDir, now)
		if err == nil {
			return i, sID, tAddr, pLoad, ts, sNum, nil
		}
	}
	return -1, 0, "", nil, 0, 0, ErrDecryptionFailed
}

func appendTargetAddress(buf []byte, address string) ([]byte, error) {
	var host string
	var port int
	if strings.HasPrefix(address, "icmp:") {
		host = strings.TrimPrefix(address, "icmp:")
		port = 0
	} else {
		var portText string
		var err error
		host, portText, err = net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("invalid address %q: %w", address, err)
		}
		port, err = strconv.Atoi(portText)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid port %q", portText)
		}
	}

	if ip := net.ParseIP(host); ip != nil {
		if ipv4 := ip.To4(); ipv4 != nil {
			buf = append(buf, 0x01)
			buf = append(buf, ipv4...)
		} else {
			buf = append(buf, 0x04)
			buf = append(buf, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("invalid domain host length: %d", len(host))
		}
		buf = append(buf, 0x03, byte(len(host)))
		buf = append(buf, host...)
	}
	buf = binary.BigEndian.AppendUint16(buf, uint16(port))
	return buf, nil
}

func decodeTargetAddress(data []byte) (targetAddress string, payload []byte, err error) {
	if len(data) < 1 {
		return "", nil, ErrInvalidAddress
	}

	offset := 0
	var host string
	addrType := data[offset]
	offset++

	switch addrType {
	case 0x01: // IPv4
		if len(data) < offset+4+2 {
			return "", nil, ErrInvalidAddress
		}
		host = net.IP(data[offset : offset+4]).String()
		offset += 4
	case 0x03: // Domain
		if len(data) < offset+1 {
			return "", nil, ErrInvalidAddress
		}
		domainLen := int(data[offset])
		offset++
		if domainLen == 0 || len(data) < offset+domainLen+2 {
			return "", nil, ErrInvalidAddress
		}
		host = string(data[offset : offset+domainLen])
		offset += domainLen
	case 0x04: // IPv6
		if len(data) < offset+16+2 {
			return "", nil, ErrInvalidAddress
		}
		host = net.IP(data[offset : offset+16]).String()
		offset += 16
	default:
		return "", nil, ErrInvalidAddressType
	}

	port := binary.BigEndian.Uint16(data[offset : offset+2])
	offset += 2

	if port == 0 {
		targetAddress = "icmp:" + host
	} else {
		targetAddress = net.JoinHostPort(host, strconv.Itoa(int(port)))
	}
	if len(data) > offset {
		payload = data[offset:]
	}
	return targetAddress, payload, nil
}

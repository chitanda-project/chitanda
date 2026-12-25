package plainudp

import (
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// QUIC Look constants (RFC 9000 wire shape).
const (
	QUICVersion1            uint32 = 0x00000001
	QUICShortHeaderSize            = 11 // 1B flags + 8B DCID + 2B obfuscated PN
	QUICInitialMinSize             = 1200
	QUICLookAntiAmpFactor          = 3 // RFC 9000 strict 3x anti-amplification cap
	quicLookInitialMagic           = "CHITANDA-QUIC-LOOK-V3"
	quicLookShortCIDLabel          = "CHITANDA-QUIC-CID-V3"
	quicLookHybridKeyLabel         = "CHITANDA-QUIC-HYBRID-V3"
)

var (
	ErrNotQUICLookPacket   = errors.New("plainudp/quiclook: not a QUIC look packet")
	ErrQUICLookAuthFailed  = errors.New("plainudp/quiclook: handshake authentication failed")
	ErrAntiAmpBudgetHit    = errors.New("plainudp/quiclook: 3x anti-amplification budget exceeded")
)

// DeriveRouteCID computes a stable, per-route 8-byte QUIC Connection ID from
// PSK and sessionID so a route's QUIC 1-RTT short headers look like one
// coherent HTTP/3 connection while remaining unforgeable.
func DeriveRouteCID(psk []byte, sessionID uint64) [8]byte {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte(quicLookShortCIDLabel))
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], sessionID)
	mac.Write(sb[:])
	sum := mac.Sum(nil)
	var cid [8]byte
	copy(cid[:], sum[:8])
	return cid
}

// WrapQUICShortHeader wraps an encrypted plainudp packet inside an RFC 9000
// QUIC 1-RTT Short Header:
//
//	[0x40 | fixed bit | 2B pnLen] [8B Route DCID] [2B masked PN] [encrypted payload]
func WrapQUICShortHeader(dst []byte, cid [8]byte, pn uint16, encryptedPayload []byte) []byte {
	need := QUICShortHeaderSize + len(encryptedPayload)
	if cap(dst) < need {
		dst = make([]byte, need)
	} else {
		dst = dst[:need]
	}
	// First byte: 0 (short header) | 1 (fixed bit) | 0 (spin) | 00 (reserved) | 0 (key phase) | 01 (2-byte PN)
	dst[0] = 0x41
	copy(dst[1:9], cid[:])
	// Mask PN with first 2 bytes of the encrypted payload (random nonce) to look uniform.
	mask := uint16(0)
	if len(encryptedPayload) >= 2 {
		mask = binary.BigEndian.Uint16(encryptedPayload[:2])
	}
	binary.BigEndian.PutUint16(dst[9:11], pn^mask)
	copy(dst[11:], encryptedPayload)
	return dst
}

// UnwrapQUICShortHeader validates a QUIC 1-RTT Short Header and returns its
// DCID and inner encrypted payload.
func UnwrapQUICShortHeader(pkt []byte) (cid [8]byte, payload []byte, err error) {
	if len(pkt) < QUICShortHeaderSize+HeaderSize+16 {
		return cid, nil, ErrNotQUICLookPacket
	}
	// Short header must have bit 7 == 0 and fixed bit 6 == 1.
	if pkt[0]&0xC0 != 0x40 {
		return cid, nil, ErrNotQUICLookPacket
	}
	copy(cid[:], pkt[1:9])
	return cid, pkt[QUICShortHeaderSize:], nil
}

// IsQUICLongHeader reports whether pkt begins with an RFC 9000 Long Header
// (Initial / 0-RTT / Handshake / Retry), as sent by browsers and probers.
func IsQUICLongHeader(pkt []byte) bool {
	return len(pkt) >= 6 && (pkt[0]&0xC0) == 0xC0
}

// HybridHandshakeOffer is the client's 1-RTT X25519 + ML-KEM-768 initial offer
// carried inside a Chrome-shaped >=1200B QUIC v1 Initial packet.
type HybridHandshakeOffer struct {
	ClientX25519 *ecdh.PrivateKey
	ClientMLKEM  *mlkem.DecapsulationKey768
	SessionID    uint64
	WirePacket   []byte
}

// BuildQUICLookInitial builds a Chrome-like >=1200B QUIC v1 Initial packet
// carrying SNI (lookName), an ephemeral X25519 public key (32B), an ephemeral
// ML-KEM-768 encapsulation key (1184B), and a PSK-keyed HMAC tag so the server
// can distinguish real clients from active probers in constant time.
func BuildQUICLookInitial(psk []byte, sessionID uint64, lookName string, now time.Time) (*HybridHandshakeOffer, error) {
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("quiclook x25519: %w", err)
	}
	mlKey, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("quiclook mlkem768: %w", err)
	}
	xPub := xPriv.PublicKey().Bytes()         // 32 bytes
	ek := mlKey.EncapsulationKey().Bytes()    // 1184 bytes
	cid := DeriveRouteCID(psk, sessionID)

	// Payload layout inside QUIC Initial:
	// [0xC3] [Version=1 (4B)] [DCIDLen=8][DCID(8B)] [SCIDLen=8][SCID(8B)]
	// [TokenLen=0] [Length(2B)] [SNILen(1B)][SNI] [Timestamp(8B)][SessionID(8B)]
	// [X25519Pub(32B)][MLKEM768EK(1184B)][AuthTag(32B)]
	sniBytes := []byte(lookName)
	if len(sniBytes) > 253 {
		sniBytes = sniBytes[:253]
	}
	var scid [8]byte
	_, _ = rand.Read(scid[:])

	var body []byte
	body = append(body, byte(len(sniBytes)))
	body = append(body, sniBytes...)
	body = binary.BigEndian.AppendUint64(body, uint64(now.Unix()))
	body = binary.BigEndian.AppendUint64(body, sessionID)
	body = append(body, xPub...)
	body = append(body, ek...)

	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte(quicLookInitialMagic))
	mac.Write(cid[:])
	mac.Write(scid[:])
	mac.Write(body)
	tag := mac.Sum(nil) // 32 bytes
	body = append(body, tag...)

	pkt := make([]byte, 0, max(QUICInitialMinSize, 24+len(body)))
	pkt = append(pkt, 0xC3) // Long header | Fixed | Initial (00) | 4-byte PN
	pkt = binary.BigEndian.AppendUint32(pkt, QUICVersion1)
	pkt = append(pkt, 8)
	pkt = append(pkt, cid[:]...)
	pkt = append(pkt, 8)
	pkt = append(pkt, scid[:]...)
	pkt = append(pkt, 0) // token length = 0
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(len(body)))
	pkt = append(pkt, body...)
	for len(pkt) < QUICInitialMinSize {
		pkt = append(pkt, 0x00)
	}

	return &HybridHandshakeOffer{
		ClientX25519: xPriv,
		ClientMLKEM:  mlKey,
		SessionID:    sessionID,
		WirePacket:   pkt,
	}, nil
}

// HybridHandshakeResult holds the 1-RTT server response and derived hybrid session key.
type HybridHandshakeResult struct {
	SessionID      uint64
	SNI            string
	ResponsePacket []byte
	HybridPSK      [32]byte
}

// AcceptQUICLookInitial verifies a client's QUIC Look Initial packet against psk,
// performs X25519 + ML-KEM-768 encapsulation, and returns a QUIC Handshake
// response packet + the post-quantum hybrid session PSK.
// Returns ErrQUICLookAuthFailed for unauthenticated packets (which the caller
// should forward to QUICLookFallbackRelay!).
func AcceptQUICLookInitial(psk []byte, pkt []byte, now time.Time) (*HybridHandshakeResult, error) {
	if !IsQUICLongHeader(pkt) || len(pkt) < 24 {
		return nil, ErrNotQUICLookPacket
	}
	if binary.BigEndian.Uint32(pkt[1:5]) != QUICVersion1 {
		return nil, ErrQUICLookAuthFailed
	}
	dcidLen := int(pkt[5])
	off := 6
	if dcidLen != 8 || off+dcidLen+1 > len(pkt) {
		return nil, ErrQUICLookAuthFailed
	}
	dcid := pkt[off : off+8]
	off += 8
	scidLen := int(pkt[off])
	off++
	if scidLen != 8 || off+scidLen+3 > len(pkt) {
		return nil, ErrQUICLookAuthFailed
	}
	scid := pkt[off : off+8]
	off += 8
	if pkt[off] != 0 {
		return nil, ErrQUICLookAuthFailed
	}
	off++
	bodyLen := int(binary.BigEndian.Uint16(pkt[off : off+2]))
	off += 2
	if bodyLen < 1+8+8+32+mlkem.EncapsulationKeySize768+32 || off+bodyLen > len(pkt) {
		return nil, ErrQUICLookAuthFailed
	}
	body := pkt[off : off+bodyLen]
	payload := body[:len(body)-32]
	gotTag := body[len(body)-32:]

	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte(quicLookInitialMagic))
	mac.Write(dcid)
	mac.Write(scid)
	mac.Write(payload)
	if !hmac.Equal(gotTag, mac.Sum(nil)) {
		return nil, ErrQUICLookAuthFailed
	}

	sniLen := int(payload[0])
	pos := 1
	if pos+sniLen+8+8+32+mlkem.EncapsulationKeySize768 != len(payload) {
		return nil, ErrQUICLookAuthFailed
	}
	sni := string(payload[pos : pos+sniLen])
	pos += sniLen
	ts := binary.BigEndian.Uint64(payload[pos : pos+8])
	pos += 8
	diff := int64(uint64(now.Unix())) - int64(ts)
	if diff < -int64(MaxTimestampSkew/time.Second) || diff > int64(MaxTimestampSkew/time.Second) {
		return nil, ErrTimestampExpired
	}
	sid := binary.BigEndian.Uint64(payload[pos : pos+8])
	pos += 8
	clientXPubBytes := payload[pos : pos+32]
	pos += 32
	ekBytes := payload[pos : pos+mlkem.EncapsulationKeySize768]

	clientXPub, err := ecdh.X25519().NewPublicKey(clientXPubBytes)
	if err != nil {
		return nil, ErrQUICLookAuthFailed
	}
	srvXPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	xSecret, err := srvXPriv.ECDH(clientXPub)
	if err != nil {
		return nil, ErrQUICLookAuthFailed
	}
	ek, err := mlkem.NewEncapsulationKey768(ekBytes)
	if err != nil {
		return nil, ErrQUICLookAuthFailed
	}
	pqSecret, pqCT := ek.Encapsulate() // 32B secret, 1088B ciphertext

	hybridPSK := deriveHybridPSK(psk, xSecret, pqSecret, sid)

	// Build QUIC Handshake Long Header response (0xE3).
	respBody := make([]byte, 0, 8+32+len(pqCT)+32)
	respBody = binary.BigEndian.AppendUint64(respBody, sid)
	respBody = append(respBody, srvXPriv.PublicKey().Bytes()...)
	respBody = append(respBody, pqCT...)
	rmac := hmac.New(sha256.New, psk)
	rmac.Write([]byte(quicLookInitialMagic + "-RESP"))
	rmac.Write(scid)
	rmac.Write(dcid)
	rmac.Write(respBody)
	respBody = append(respBody, rmac.Sum(nil)...)

	resp := make([]byte, 0, 24+len(respBody))
	resp = append(resp, 0xE3) // Long header | Fixed | Handshake (10)
	resp = binary.BigEndian.AppendUint32(resp, QUICVersion1)
	resp = append(resp, 8)
	resp = append(resp, scid...)
	resp = append(resp, 8)
	resp = append(resp, dcid...)
	resp = binary.BigEndian.AppendUint16(resp, uint16(len(respBody)))
	resp = append(resp, respBody...)

	return &HybridHandshakeResult{
		SessionID:      sid,
		SNI:            sni,
		ResponsePacket: resp,
		HybridPSK:      hybridPSK,
	}, nil
}

// CompleteQUICLookHandshake completes the client side of the 1-RTT X25519 +
// ML-KEM-768 handshake and returns the matching 32-byte post-quantum hybrid PSK.
func CompleteQUICLookHandshake(psk []byte, offer *HybridHandshakeOffer, resp []byte) ([32]byte, error) {
	var zero [32]byte
	if !IsQUICLongHeader(resp) || len(resp) < 24 {
		return zero, ErrNotQUICLookPacket
	}
	if binary.BigEndian.Uint32(resp[1:5]) != QUICVersion1 {
		return zero, ErrQUICLookAuthFailed
	}
	if resp[5] != 8 || resp[14] != 8 {
		return zero, ErrQUICLookAuthFailed
	}
	dcid := resp[6:14]  // echoed client SCID
	scid := resp[15:23] // server CID (client DCID)
	bodyLen := int(binary.BigEndian.Uint16(resp[23:25]))
	if bodyLen != 8+32+mlkem.CiphertextSize768+32 || 25+bodyLen > len(resp) {
		return zero, ErrQUICLookAuthFailed
	}
	body := resp[25 : 25+bodyLen]
	payload := body[:len(body)-32]
	gotTag := body[len(body)-32:]

	rmac := hmac.New(sha256.New, psk)
	rmac.Write([]byte(quicLookInitialMagic + "-RESP"))
	rmac.Write(dcid)
	rmac.Write(scid)
	rmac.Write(payload)
	if !hmac.Equal(gotTag, rmac.Sum(nil)) {
		return zero, ErrQUICLookAuthFailed
	}

	sid := binary.BigEndian.Uint64(payload[0:8])
	if sid != offer.SessionID {
		return zero, ErrQUICLookAuthFailed
	}
	srvXPub, err := ecdh.X25519().NewPublicKey(payload[8:40])
	if err != nil {
		return zero, ErrQUICLookAuthFailed
	}
	xSecret, err := offer.ClientX25519.ECDH(srvXPub)
	if err != nil {
		return zero, ErrQUICLookAuthFailed
	}
	pqSecret, err := offer.ClientMLKEM.Decapsulate(payload[40 : 40+mlkem.CiphertextSize768])
	if err != nil {
		return zero, ErrQUICLookAuthFailed
	}
	return deriveHybridPSK(psk, xSecret, pqSecret, sid), nil
}

func deriveHybridPSK(psk, xSecret, pqSecret []byte, sid uint64) [32]byte {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte(quicLookHybridKeyLabel))
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], sid)
	mac.Write(sb[:])
	mac.Write(xSecret)
	mac.Write(pqSecret)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// QUICLookFallbackRelay transparently proxies unauthenticated UDP probes to a
// real HTTP/3 site (look_target) while strictly enforcing RFC 9000's 3x
// anti-amplification budget per source address.
type QUICLookFallbackRelay struct {
	targetAddr *net.UDPAddr
	sendToPeer func(to *net.UDPAddr, data []byte) error
	maxPeers   int
	peerIdle   time.Duration

	mu     sync.Mutex
	peers  map[netip.AddrPort]*fallbackPeer
	closed atomic.Bool
}

type fallbackPeer struct {
	from        *net.UDPAddr
	upstream    *net.UDPConn
	bytesIn     atomic.Int64
	bytesOut    atomic.Int64
	lastActive  atomic.Int64
	cancel      context.CancelFunc
}

// NewQUICLookFallbackRelay constructs an anti-amplification-capped HTTP/3 fallback relay.
func NewQUICLookFallbackRelay(target string, sendToPeer func(to *net.UDPAddr, data []byte) error) (*QUICLookFallbackRelay, error) {
	ua, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return nil, fmt.Errorf("quiclook fallback target %q: %w", target, err)
	}
	return &QUICLookFallbackRelay{
		targetAddr: ua,
		sendToPeer: sendToPeer,
		maxPeers:   256,
		peerIdle:   30 * time.Second,
		peers:      make(map[netip.AddrPort]*fallbackPeer),
	}, nil
}

// Forward relays one unauthenticated datagram from peer to the real HTTP/3 site,
// crediting 3x its byte length toward the peer's response budget.
func (r *QUICLookFallbackRelay) Forward(ctx context.Context, from *net.UDPAddr, pkt []byte) error {
	if r.closed.Load() || from == nil || len(pkt) == 0 {
		return nil
	}
	ap := from.AddrPort()
	key := netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())

	r.mu.Lock()
	p := r.peers[key]
	if p == nil {
		if len(r.peers) >= r.maxPeers {
			r.evictOldestLocked()
		}
		up, err := net.DialUDP("udp", nil, r.targetAddr)
		if err != nil {
			r.mu.Unlock()
			return err
		}
		pctx, pcancel := context.WithCancel(ctx)
		p = &fallbackPeer{
			from:     from,
			upstream: up,
			cancel:   pcancel,
		}
		p.lastActive.Store(time.Now().UnixNano())
		r.peers[key] = p
		go r.pumpUpstream(pctx, key, p)
	}
	r.mu.Unlock()

	p.bytesIn.Add(int64(len(pkt)))
	p.lastActive.Store(time.Now().UnixNano())
	_, err := p.upstream.Write(pkt)
	return err
}

func (r *QUICLookFallbackRelay) pumpUpstream(ctx context.Context, key netip.AddrPort, p *fallbackPeer) {
	defer func() {
		_ = p.upstream.Close()
		r.mu.Lock()
		if r.peers[key] == p {
			delete(r.peers, key)
		}
		r.mu.Unlock()
	}()
	buf := make([]byte, 2048)
	for {
		if ctx.Err() != nil || r.closed.Load() {
			return
		}
		_ = p.upstream.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := p.upstream.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if time.Since(time.Unix(0, p.lastActive.Load())) >= r.peerIdle {
					return
				}
				continue
			}
			return
		}
		// Enforce strict 3x anti-amplification budget.
		budget := p.bytesIn.Load() * QUICLookAntiAmpFactor
		if p.bytesOut.Load()+int64(n) > budget {
			continue
		}
		p.bytesOut.Add(int64(n))
		p.lastActive.Store(time.Now().UnixNano())
		if r.sendToPeer != nil {
			_ = r.sendToPeer(p.from, buf[:n])
		}
	}
}

func (r *QUICLookFallbackRelay) evictOldestLocked() {
	var oldestKey netip.AddrPort
	var oldestAt int64
	for k, p := range r.peers {
		at := p.lastActive.Load()
		if oldestAt == 0 || at < oldestAt {
			oldestAt = at
			oldestKey = k
		}
	}
	if p := r.peers[oldestKey]; p != nil {
		p.cancel()
		_ = p.upstream.Close()
		delete(r.peers, oldestKey)
	}
}

// Close shuts down all fallback relay sockets.
func (r *QUICLookFallbackRelay) Close() error {
	if !r.closed.Swap(true) {
		r.mu.Lock()
		for k, p := range r.peers {
			p.cancel()
			_ = p.upstream.Close()
			delete(r.peers, k)
		}
		r.mu.Unlock()
	}
	return nil
}

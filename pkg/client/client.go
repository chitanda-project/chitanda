// Package client provides the core MyXray client SDK for embedding into
// proxy frameworks (such as Xray-core and Mihomo/Clash.Meta) or standalone binaries.
// It exposes standard Go net.Conn (TCP) and net.PacketConn (UDP) interfaces.
package client

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/violetaini/chitanda/internal/auth"
	"github.com/violetaini/chitanda/internal/icmpmsg"
	"github.com/violetaini/chitanda/internal/quicconfig"
	"github.com/violetaini/chitanda/internal/sessioncache"
)

const (
	HeaderTarget         = "X-Session-Target"
	HeaderTimestamp      = "X-Session-Time"
	HeaderNonce          = "X-Session-Nonce"
	HeaderSignature      = "X-Session-Auth"
	HeaderSessionOK      = "X-Session-OK"
	HeaderFraming        = "X-Session-Framing"
	HeaderMode           = "X-Session-Mode"
	ModeTCPv2            = "tcp-v2"
	ModeUDPv2            = "udp-v2"
	UDPAssociationTarget = "udp-association"

	TCPTransportAuto    = "auto"
	TCPTransportH2      = "h2"
	TCPTransportH3      = "h3"
	TCPTransportPlainH1 = "plain-h1"
	TCPTransportH1      = "h1"
	TCPTransportStream  = "stream"
	DefaultTCPTransport = TCPTransportH2
	DefaultTCPPoolSize  = 4

	defaultCarrierTimeout = 15 * time.Second
	autoH2ConnectTimeout  = 4 * time.Second
)

// Config holds the client configuration.
type Config struct {
	Server                string // e.g. "170.9.59.149:11322"
	ServerName            string // e.g. "status.chitanda.org"
	PSK                   []byte // 32+ bytes PSK
	Path                  string // e.g. "/your-private-path"
	TCPTransport          string // "h2" (default), "auto", "h3", or "h1" (alias: "plain-h1")
	TCPPoolSize           int    // Number of independent physical TCP carriers (H2 or H3, default 4)
	UDPPoolSize           int    // Number of independent physical UDP carriers (H3, default TCPPoolSize or 4)
	SessionCacheFile      string // optional persistent session cache path
	QUICInitialPacketSize uint16 // 1200 - 1452, default 1452
	InsecureSkipVerify    bool   // skip TLS certificate verification
	ServerID              string // optional target server ID for RawStream cross-node replay protection
	DialContext           func(ctx context.Context, network, addr string) (net.Conn, error)
	ListenPacket          func(ctx context.Context, network, addr string) (net.PacketConn, error)
	// DialPacket optionally opens a packet socket to the resolved tunnel peer.
	// Embedding cores can route this through their own UDP dispatcher.
	DialPacket  func(ctx context.Context, remote *net.UDPAddr) (net.PacketConn, error)
	ResolveUDP  func(ctx context.Context, network, addr string) (*net.UDPAddr, error)
	Autoscaler  AutoscalerPlugin // optional dynamic auto-scaling plugin
	MaxPoolSize int              // max allowed carriers under scaling (default 8, max 16)

	// Optional Wire v3 / H3 BBR enhancements (zero values preserve exact Wire v2 behavior).
	QUICCC    string // "bbr" (default) or "cubic"
	FECMode   string // "", "auto" (default on v3), "on", "off"
	HARQ      bool   // Enable bounded HARQ on-demand repairs when FEC active
	Calibrate bool   // Enable runtime drop-window binary search & PMTU discovery
	QUICLook  bool   // Wrap Plain-UDP in Chrome QUIC v1 Initial (X25519+ML-KEM-768) + Short-Header
	LookName  string // SNI carried in QUIC Look Initial (e.g. "cloudflare.com")
	UDPPorts  []int  // Candidate server UDP ports for multi-port OWD scoring & seamless migration
	Cipher    string // "", "xchacha20-poly1305" (default), or "aes-256-gcm" (VAES accelerated)
}

// Client is the MyXray core client engine.
type Client struct {
	cfg            Config
	rootURL        string
	requestURL     string
	carrierMu      sync.RWMutex
	scaleMu        sync.Mutex
	h2Clients      []*h2TransportClient
	baseH2Carriers int
	nextH2Idx      atomic.Uint64
	h3Managers     []*h3TransportManager
	baseH3Carriers int
	nextH3Idx      atomic.Uint64
	sessionCache   *sessioncache.Cache
	prober         *h2Prober
	autoscaler     AutoscalerPlugin
	maxCarriers    int
	packetConnFn   func(ctx context.Context) (net.PacketConn, error)
	mu             sync.Mutex
	closed         bool
	rawLifetime    context.Context
	rawCancel      context.CancelFunc
	rawConnections map[io.Closer]struct{}
	calibCache     *plainUDPCalibCache
}

// SetListenPacketForTest allows injecting a mock PacketConn for unit testing client methods like Ping.
func (c *Client) SetListenPacketForTest(fn func(ctx context.Context) (net.PacketConn, error)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.packetConnFn = fn
}

func (c *Client) dialRaw(ctx context.Context, network, addr string) (net.Conn, error) {
	var conn net.Conn
	var err error
	if c.cfg.DialContext != nil {
		conn, err = c.cfg.DialContext(ctx, network, addr)
	} else {
		var dialer net.Dialer
		conn, err = dialer.DialContext(ctx, network, addr)
	}
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, err
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}
	owned := &ownedRawConn{Conn: conn, owner: c}
	owned.opening, _ = ctx.Value(rawOpeningKey{}).(*rawOpening)
	if err := c.registerRaw(owned); err != nil {
		_ = owned.Close()
		return nil, err
	}
	return owned, nil
}

// New creates and initializes a new MyXray Client.
func New(cfg Config) (*Client, error) {
	if err := ValidateConfig(cfg); err != nil {
		return nil, err
	}
	if cfg.TCPTransport == TCPTransportStream {
		if cfg.Server == "" || len(cfg.PSK) < 32 {
			return nil, errors.New("server and valid PSK (>=32 bytes) are required for stream")
		}
		if cfg.ServerName == "" {
			cfg.ServerName = cfg.Server
		}
	} else if cfg.TCPTransport == TCPTransportPlainH1 || cfg.TCPTransport == TCPTransportH1 {
		if cfg.Server == "" || len(cfg.PSK) < 32 || cfg.Path == "" {
			return nil, errors.New("server, path, and valid PSK (>=32 bytes) are required for h1")
		}
		if cfg.ServerName == "" {
			cfg.ServerName = cfg.Server
		}
	} else {
		if cfg.Server == "" || cfg.ServerName == "" || len(cfg.PSK) < 32 || cfg.Path == "" {
			return nil, errors.New("server, serverName, path, and valid PSK (>=32 bytes) are required")
		}
	}
	if cfg.TCPTransport == "" {
		cfg.TCPTransport = DefaultTCPTransport
	}
	if cfg.TCPTransport != TCPTransportH2 && cfg.TCPTransport != TCPTransportAuto && cfg.TCPTransport != TCPTransportH3 && cfg.TCPTransport != TCPTransportPlainH1 && cfg.TCPTransport != TCPTransportH1 && cfg.TCPTransport != TCPTransportStream {
		return nil, fmt.Errorf("invalid tcp transport %q: must be h2, auto, h3, h1, or stream", cfg.TCPTransport)
	}
	if cfg.TCPPoolSize <= 0 {
		cfg.TCPPoolSize = DefaultTCPPoolSize
	}
	if cfg.TCPPoolSize > 16 {
		cfg.TCPPoolSize = 16
	}
	if cfg.UDPPoolSize <= 0 {
		cfg.UDPPoolSize = cfg.TCPPoolSize
	}
	if cfg.UDPPoolSize > 16 {
		cfg.UDPPoolSize = 16
	}
	if cfg.QUICInitialPacketSize == 0 {
		cfg.QUICInitialPacketSize = quicconfig.DefaultInitialPacketSize
	}

	port := portOf(cfg.Server)
	scheme := "https://"
	if cfg.TCPTransport == TCPTransportPlainH1 || cfg.TCPTransport == TCPTransportH1 {
		scheme = "http://"
	}
	rootURL := scheme + net.JoinHostPort(cfg.ServerName, port) + "/"
	requestURL := strings.TrimSuffix(rootURL, "/") + cfg.Path

	var cache *sessioncache.Cache
	if cfg.SessionCacheFile != "" {
		c, err := sessioncache.Open(cfg.SessionCacheFile)
		if err == nil {
			cache = c
		}
	}

	var h2Clients []*h2TransportClient
	var h3Managers []*h3TransportManager

	if cfg.TCPTransport != TCPTransportPlainH1 && cfg.TCPTransport != TCPTransportH1 && cfg.TCPTransport != TCPTransportStream {
		// H2 / H3 initialization
		h2Count := cfg.TCPPoolSize
		if cfg.TCPTransport == TCPTransportH3 {
			h2Count = 0
		}
		for i := 0; i < h2Count; i++ {
			h2Cli, err := newH2TransportClient(cfg.Server, cfg.ServerName, rootURL, requestURL, cfg.Path, cfg.PSK, cfg.InsecureSkipVerify, cfg.DialContext)
			if err != nil {
				return nil, fmt.Errorf("init h2 client %d: %w", i, err)
			}
			h2Clients = append(h2Clients, h2Cli)
		}

		h3Count := cfg.UDPPoolSize
		if cfg.TCPTransport == TCPTransportH3 || cfg.TCPTransport == TCPTransportAuto {
			if cfg.TCPPoolSize > h3Count {
				h3Count = cfg.TCPPoolSize
			}
		}
		for i := 0; i < h3Count; i++ {
			mgr := newH3TransportManager(
				cfg.Server, cfg.ServerName, rootURL, requestURL, cfg.Path, cfg.PSK, cache, cfg.QUICInitialPacketSize, cfg.InsecureSkipVerify, cfg.ListenPacket, cfg.ResolveUDP, cfg.DialPacket,
			)
			quicconfig.ApplyCC(mgr.quicConfig, cfg.QUICCC)
			h3Managers = append(h3Managers, mgr)
		}
	}

	maxCarriers := cfg.MaxPoolSize
	if maxCarriers <= 0 {
		maxCarriers = 8
	}
	if maxCarriers > 16 {
		maxCarriers = 16
	}
	if maxCarriers < cfg.TCPPoolSize {
		maxCarriers = cfg.TCPPoolSize
	}
	if maxCarriers < cfg.UDPPoolSize {
		maxCarriers = cfg.UDPPoolSize
	}

	c := &Client{
		cfg:            cfg,
		rootURL:        rootURL,
		requestURL:     requestURL,
		h2Clients:      h2Clients,
		baseH2Carriers: len(h2Clients),
		h3Managers:     h3Managers,
		baseH3Carriers: len(h3Managers),
		sessionCache:   cache,
		maxCarriers:    maxCarriers,
		autoscaler:     cfg.Autoscaler,
		calibCache:     newPlainUDPCalibCache(defaultCalibCacheTTL),
	}
	if cfg.TCPTransport == TCPTransportAuto {
		c.prober = newH2Prober(c)
	}
	if c.autoscaler != nil {
		if err := c.autoscaler.Init(c); err != nil {
			c.Close()
			return nil, fmt.Errorf("init autoscaler plugin: %w", err)
		}
	}
	return c, nil
}

// DialContext establishes an outbound TCP connection to target (host:port).
// Returns a standard net.Conn that can be directly used by Xray or Mihomo.
func (c *Client) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, errors.New("client closed")
	}
	c.mu.Unlock()

	if c.cfg.TCPTransport == TCPTransportStream || c.cfg.TCPTransport == TCPTransportPlainH1 || c.cfg.TCPTransport == TCPTransportH1 {
		opening, err := c.beginRawOpen(ctx)
		if err != nil {
			return nil, err
		}
		established := false
		defer func() {
			if !established {
				opening.close()
			}
		}()
		var conn net.Conn
		if c.cfg.TCPTransport == TCPTransportStream {
			conn, err = c.dialRawStream(opening.ctx, address)
		} else {
			conn, err = c.dialPlainH1(opening.ctx, address)
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		if err := opening.establish(); err != nil {
			_ = conn.Close()
			return nil, err
		}
		established = true
		return conn, nil
	}

	if c.cfg.TCPTransport == TCPTransportH2 || (c.cfg.TCPTransport == TCPTransportAuto && !c.prober.h2Degraded.Load()) {
		if h2Cli := c.pickBestH2Client(); h2Cli != nil {
			h2Ctx := ctx
			var cancel context.CancelFunc
			if c.cfg.TCPTransport == TCPTransportAuto {
				h2Ctx, cancel = context.WithTimeout(ctx, autoH2ConnectTimeout)
			}
			conn, err := h2Cli.dialH2TCP(h2Ctx, address)
			if cancel != nil {
				cancel()
			}
			if err == nil {
				return conn, nil
			}
			h2Cli.activeStreams.Add(-1)
			if c.cfg.TCPTransport == TCPTransportH2 {
				return nil, fmt.Errorf("h2 tcp dial failed: %w", err)
			}
			// In auto mode, fallback to H3 if caller's root context is not canceled
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
	}
	h3Mgr := c.reserveH3Manager()
	if h3Mgr == nil {
		return nil, errors.New("no H3 transport available")
	}
	conn, err := h3Mgr.dialH3TCP(ctx, address)
	if err != nil {
		h3Mgr.activeStreams.Add(-1)
		return nil, err
	}
	return conn, nil
}

func (c *Client) pickBestH2Client() *h2TransportClient {
	c.carrierMu.RLock()
	n := len(c.h2Clients)
	if n == 0 {
		c.carrierMu.RUnlock()
		return nil
	}
	if n == 1 {
		cli := c.h2Clients[0]
		active := cli.activeStreams.Add(1)
		c.carrierMu.RUnlock()
		if c.autoscaler != nil {
			c.autoscaler.OnActivity("h2", active, 1)
		}
		return cli
	}

	start := int(c.nextH2Idx.Add(1) % uint64(n))
	best := c.h2Clients[start]
	minActive := best.activeStreams.Load()

	for i := 1; i < n; i++ {
		idx := (start + i) % n
		cli := c.h2Clients[idx]
		active := cli.activeStreams.Load()
		if active < minActive {
			minActive = active
			best = cli
		}
	}
	best.activeStreams.Add(1)
	c.carrierMu.RUnlock()

	if c.autoscaler != nil {
		c.autoscaler.OnActivity("h2", minActive+1, n)
	}
	return best
}

func (c *Client) pickBestH3Manager() *h3TransportManager {
	c.carrierMu.RLock()
	n := len(c.h3Managers)
	if n == 0 {
		c.carrierMu.RUnlock()
		return nil
	}
	if n == 1 {
		mgr := c.h3Managers[0]
		active := mgr.activeStreams.Add(1)
		c.carrierMu.RUnlock()
		if c.autoscaler != nil {
			c.autoscaler.OnActivity("h3", active, 1)
		}
		return mgr
	}

	start := int(c.nextH3Idx.Add(1) % uint64(n))
	best := c.h3Managers[start]
	minActive := best.activeStreams.Load()

	for i := 1; i < n; i++ {
		idx := (start + i) % n
		manager := c.h3Managers[idx]
		active := manager.activeStreams.Load()
		if active < minActive {
			minActive = active
			best = manager
		}
	}
	best.activeStreams.Add(1)
	c.carrierMu.RUnlock()

	if c.autoscaler != nil {
		c.autoscaler.OnActivity("h3", minActive+1, n)
	}
	return best
}

func (c *Client) reserveH3Manager() *h3TransportManager {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	return c.pickBestH3Manager()
}

// ListenPacket creates a net.PacketConn for native UDP proxying over QUIC Datagrams (or Plain-UDP Datagrams).
// Returns a net.PacketConn that can be directly used by Xray or Mihomo for UDP associate / datagram dispatch.
func (c *Client) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, errors.New("client closed")
	}
	pktFn := c.packetConnFn
	c.mu.Unlock()

	if pktFn != nil {
		return pktFn(ctx)
	}

	if c.cfg.TCPTransport == TCPTransportPlainH1 || c.cfg.TCPTransport == TCPTransportH1 || c.cfg.TCPTransport == TCPTransportStream {
		opening, err := c.beginRawOpen(ctx)
		if err != nil {
			return nil, err
		}
		established := false
		defer func() {
			if !established {
				opening.close()
			}
		}()
		pconn, err := newPlainUDPConnWithOptions(opening.ctx, c.cfg.Server, c.cfg.PSK, c.cfg.ServerID, PlainUDPOptions{
			FECMode:    c.cfg.FECMode,
			HARQ:       c.cfg.HARQ,
			Calibrate:  c.cfg.Calibrate,
			CalibCache: c.calibCache,
			QUICLook:   c.cfg.QUICLook,
			LookName:   c.cfg.LookName,
			UDPPorts:   c.cfg.UDPPorts,
			Cipher:     c.cfg.Cipher,
		}, c.cfg.ListenPacket, c.cfg.ResolveUDP, c.cfg.DialPacket)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		pconn.owner = c
		pconn.opening = opening
		if err := c.registerRaw(pconn); err != nil {
			_ = pconn.Close()
			return nil, err
		}
		if err := opening.establish(); err != nil {
			_ = pconn.Close()
			return nil, err
		}
		established = true
		return pconn, nil
	}

	h3Mgr := c.reserveH3Manager()
	if h3Mgr == nil {
		return nil, errors.New("no H3 transport available")
	}
	pconn, err := h3Mgr.createPacketConn(ctx)
	if err != nil {
		h3Mgr.activeStreams.Add(-1)
		return nil, err
	}
	return pconn, nil
}

// Prewarm optionally warms the H2 TLS connections in the pool concurrently.
func (c *Client) Prewarm(ctx context.Context) error {
	prewarmCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	c.carrierMu.RLock()
	clients := make([]*h2TransportClient, len(c.h2Clients))
	copy(clients, c.h2Clients)
	c.carrierMu.RUnlock()

	var wg sync.WaitGroup
	for _, cli := range clients {
		wg.Add(1)
		go func(h *h2TransportClient) {
			defer wg.Done()
			_ = h.prewarm(prewarmCtx)
		}(cli)
	}
	wg.Wait()
	return nil
}

// Close terminates the client and all background connections.
func (c *Client) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	cancelRaw := c.rawCancel
	rawConnections := c.rawConnections
	c.rawConnections = nil
	c.mu.Unlock()
	if cancelRaw != nil {
		cancelRaw()
	}
	for conn := range rawConnections {
		_ = conn.Close()
	}

	if c.autoscaler != nil {
		_ = c.autoscaler.Close()
	}

	if c.prober != nil {
		c.prober.Close()
	}

	c.carrierMu.Lock()
	h2List := c.h2Clients
	c.h2Clients = nil
	h3List := c.h3Managers
	c.h3Managers = nil
	c.carrierMu.Unlock()

	for _, cli := range h2List {
		cli.close()
	}
	for _, manager := range h3List {
		manager.close()
	}
}

func portOf(address string) string {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return "443"
	}
	return port
}

func signRequest(request *http.Request, psk []byte, path, target, mode string) error {
	nonceBytes := make([]byte, 18)
	if _, err := rand.Read(nonceBytes); err != nil {
		return err
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceBytes)
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	request.Header.Set("Content-Type", "application/octet-stream")
	request.Header.Set(HeaderMode, mode)
	request.Header.Set(HeaderTarget, target)
	request.Header.Set(HeaderTimestamp, timestamp)
	request.Header.Set(HeaderNonce, nonce)
	request.Header.Set(HeaderSignature, auth.Signature(psk, mode, request.Method, path, target, timestamp, nonce))
	return nil
}

type domainUDPAddr string

func (domainUDPAddr) Network() string  { return "udp" }
func (a domainUDPAddr) String() string { return string(a) }

// ICMPAddr represents an ICMP endpoint address for ping datagrams.
type ICMPAddr struct {
	IP net.IP
}

// ValidateICMPEchoRequest is exported for embedding cores that carry ICMP over
// their UDP packet interface using destination port zero.
func ValidateICMPEchoRequest(packet []byte, ipv6 bool) error {
	return icmpmsg.ValidateEchoRequest(packet, ipv6)
}

func (a *ICMPAddr) Network() string { return "icmp" }
func (a *ICMPAddr) String() string {
	if a == nil || a.IP == nil {
		return ""
	}
	return a.IP.String()
}

func isICMPAddr(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	if _, ok := addr.(*ICMPAddr); ok {
		return true
	}
	netw := addr.Network()
	if netw == "icmp" || netw == "icmp4" || netw == "icmp6" || netw == "ip4:icmp" || netw == "ip6:ipv6-icmp" {
		return true
	}
	return strings.HasPrefix(addr.String(), "icmp:")
}

func formatDatagramAddress(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	s := addr.String()
	if isICMPAddr(addr) && !strings.HasPrefix(s, "icmp:") {
		return "icmp:" + s
	}
	return s
}

// parseUDPAddr preserves domain metadata without inventing 0.0.0.0 or invoking
// the host's DNS resolver. Datagram codecs have already validated the address.
func parseUDPAddr(addrStr string) net.Addr {
	if strings.HasPrefix(addrStr, "icmp:") {
		target := strings.TrimPrefix(addrStr, "icmp:")
		if ip := net.ParseIP(target); ip != nil {
			return &ICMPAddr{IP: ip}
		}
		return &ICMPAddr{IP: net.IPv4zero}
	}
	if ap, err := netip.ParseAddrPort(addrStr); err == nil {
		return net.UDPAddrFromAddrPort(ap)
	}
	host, portStr, err := net.SplitHostPort(addrStr)
	if err == nil {
		if port, err := strconv.Atoi(portStr); err == nil {
			if ip := net.ParseIP(host); ip != nil {
				return &net.UDPAddr{IP: ip, Port: port}
			}
			return domainUDPAddr(addrStr)
		}
	}
	return &net.UDPAddr{IP: net.IPv4zero, Port: 0}
}

// resolveUDP resolves an address string into *net.UDPAddr.
// It checks literal IP first to avoid unnecessary DNS calls, invokes the custom resolver if supplied,
// and falls back to net.Resolver to ensure Go's net.DefaultResolver is not directly relied upon.
func resolveUDP(ctx context.Context, addrStr string, fn func(context.Context, string, string) (*net.UDPAddr, error)) (*net.UDPAddr, error) {
	if ap, err := netip.ParseAddrPort(addrStr); err == nil {
		return net.UDPAddrFromAddrPort(ap), nil
	}
	host, portStr, err := net.SplitHostPort(addrStr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: port}, nil
	}
	if fn != nil {
		return fn(ctx, "udp", addrStr)
	}
	var r net.Resolver
	ips, err := r.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, errors.New("no IP resolved")
	}
	return &net.UDPAddr{IP: ips[0], Port: port}, nil
}

// Ping sends an ICMP Echo Request through the proxy datagram session to target (IP or hostname),
// waits for an Echo Reply matching the given ID and sequence number, and returns the response payload and round-trip time.
func (c *Client) Ping(ctx context.Context, target string, id, seq uint16, payload []byte) ([]byte, time.Duration, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var targetIP net.IP
	if ip := net.ParseIP(target); ip != nil {
		targetIP = ip
	} else {
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip", target)
		if err != nil {
			return nil, 0, fmt.Errorf("resolve ping target %q: %w", target, err)
		}
		if len(ips) == 0 {
			return nil, 0, fmt.Errorf("no IP address found for %q", target)
		}
		targetIP = ips[0]
	}

	pconn, err := c.ListenPacket(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("listen packet for ping: %w", err)
	}
	defer pconn.Close()

	isIPv6 := targetIP.To4() == nil
	req := icmpmsg.BuildEchoRequest(id, seq, payload, isIPv6)

	start := time.Now()
	if dl, ok := ctx.Deadline(); ok {
		_ = pconn.SetDeadline(dl)
	} else {
		_ = pconn.SetDeadline(start.Add(5 * time.Second))
	}

	if _, err := pconn.WriteTo(req, &ICMPAddr{IP: targetIP}); err != nil {
		return nil, 0, fmt.Errorf("send ping request: %w", err)
	}

	buf := make([]byte, 2048)
	expectedType := byte(icmpmsg.IPv4EchoReply)
	if isIPv6 {
		expectedType = byte(icmpmsg.IPv6EchoReply)
	}

	for {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		n, from, err := pconn.ReadFrom(buf)
		if err != nil {
			return nil, 0, fmt.Errorf("read ping reply: %w", err)
		}
		icmpAddr, ok := from.(*ICMPAddr)
		if !ok || !icmpAddr.IP.Equal(targetIP) {
			continue
		}
		echo, err := icmpmsg.ParseEcho(buf[:n])
		if err != nil {
			continue
		}
		if echo.Type == expectedType && echo.ID == id && echo.Seq == seq {
			return echo.Data, time.Since(start), nil
		}
	}
}

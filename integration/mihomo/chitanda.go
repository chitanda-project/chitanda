// Package outbound implements the Chitanda protocol outbound adapter for Mihomo with native ICMP relay and UDP forwarding.
package outbound

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/violetaini/chitanda/pkg/client"
	"github.com/violetaini/chitanda/pkg/plugin/autoscaler"

	C "github.com/metacubex/mihomo/constant"
)

type ChitandaOption struct {
	BasicOption
	Name             string `proxy:"name"`
	Server           string `proxy:"server"`
	Port             int    `proxy:"port"`
	PSK              string `proxy:"psk"`
	Path             string `proxy:"path,omitempty"`
	Transport        string `proxy:"transport,omitempty"` // "h2" (default), "h3", "auto", "h1", "stream", "plain-h1"
	SNI              string `proxy:"sni,omitempty"`
	ServerID         string `proxy:"server-id,omitempty"`
	PoolSize         int    `proxy:"pool-size,omitempty"`
	UDPPoolSize      int    `proxy:"udp-pool-size,omitempty"`
	MaxPoolSize      int    `proxy:"max-pool-size,omitempty"`
	AutoScale        *bool  `proxy:"auto-scale,omitempty"`
	ScaleUpThreshold int    `proxy:"scale-up-threshold,omitempty"`
	ScaleDownIdle    int    `proxy:"scale-down-idle,omitempty"`
	Cooldown         int    `proxy:"cooldown,omitempty"`
	UDP              *bool  `proxy:"udp,omitempty"`
	SkipCertVerify   bool   `proxy:"skip-cert-verify,omitempty"`
	QUICCC           string `proxy:"quic-cc,omitempty"`   // "bbr" (default) or "cubic"
	FECMode          string `proxy:"fec-mode,omitempty"`  // "auto" (default), "on", "off"
	HARQ             *bool  `proxy:"harq,omitempty"`      // Bounded HARQ on-demand repairs (default true)
	Calibrate        *bool  `proxy:"calibrate,omitempty"` // Drop-window calibration & PMTU discovery (default true)
	QUICLook         bool   `proxy:"quic-look,omitempty"` // Chrome QUIC v1 Initial camouflage (default false)
	LookName         string `proxy:"look-name,omitempty"` // SNI for quic-look
	Cipher           string `proxy:"cipher,omitempty"`    // "aes-256-gcm" (default, VAES) or "xchacha20-poly1305"
	UDPPorts         []int  `proxy:"udp-ports,omitempty"` // Multi-port OWD migration targets
}

type Chitanda struct {
	*Base
	option *ChitandaOption
	client *client.Client
	initMu sync.Mutex
	closed bool
}

func (c *Chitanda) ProxyInfo() C.ProxyInfo {
	info := c.Base.ProxyInfo()
	info.DialerProxy = c.option.DialerProxy
	return info
}

func NewChitanda(option ChitandaOption) (*Chitanda, error) {
	if option.Server == "" || option.Port == 0 {
		return nil, errors.New("chitanda: server and port are required")
	}
	if option.PSK == "" {
		return nil, errors.New("chitanda: psk is required")
	}
	if option.Path == "" {
		option.Path = "/api/v1/sync"
	}
	if option.Transport == "" {
		option.Transport = "h2"
	}
	if option.PoolSize <= 0 {
		option.PoolSize = 4
	}

	udpEnabled := true
	if option.UDP != nil {
		udpEnabled = *option.UDP
	} else {
		option.UDP = &udpEnabled
	}

	serverAddr := net.JoinHostPort(option.Server, strconv.Itoa(option.Port))
	sni := option.SNI
	if sni == "" && option.Transport != "h1" && option.Transport != "plain-h1" {
		sni = option.Server
	}
	if err := client.ValidateConfig(client.Config{Server: serverAddr, ServerName: sni, PSK: []byte(option.PSK), Path: option.Path, TCPTransport: option.Transport}); err != nil {
		return nil, err
	}

	c := &Chitanda{
		Base: NewBase(BaseOption{
			Name:        option.Name,
			Addr:        serverAddr,
			Type:        C.Chitanda,
			UDP:         udpEnabled,
			TFO:         false,
			Interface:   option.Interface,
			RoutingMark: option.RoutingMark,
			Prefer:      option.IPVersion,
		}),
		option: &option,
	}
	c.dialer = option.NewDialer(c.DialOptions())

	return c, nil
}

func (c *Chitanda) getClient() (*client.Client, error) {
	c.initMu.Lock()
	defer c.initMu.Unlock()

	if c.closed {
		return nil, net.ErrClosed
	}
	if c.client != nil {
		return c.client, nil
	}

	serverAddr := net.JoinHostPort(c.option.Server, strconv.Itoa(c.option.Port))
	sni := c.option.SNI
	if sni == "" && c.option.Transport != "h1" && c.option.Transport != "plain-h1" {
		sni = c.option.Server
	}

	var scaler client.AutoscalerPlugin
	if transportSupportsAutoScale(c.option.Transport) && shouldAutoScale(c.option) {
		maxCarriers := c.option.MaxPoolSize
		if maxCarriers <= 0 {
			maxCarriers = 8
		}
		scalerCfg := autoscaler.Config{
			MaxCarriers: maxCarriers,
		}
		if c.option.ScaleUpThreshold > 0 {
			scalerCfg.ScaleUpThreshold = int64(c.option.ScaleUpThreshold)
		}
		if c.option.ScaleDownIdle > 0 {
			scalerCfg.ScaleDownIdle = time.Duration(c.option.ScaleDownIdle) * time.Second
		}
		if c.option.Cooldown > 0 {
			scalerCfg.Cooldown = time.Duration(c.option.Cooldown) * time.Millisecond
		}
		scaler = autoscaler.New(scalerCfg)
	}

	quicCC := strings.ToLower(strings.TrimSpace(c.option.QUICCC))
	if quicCC == "" {
		quicCC = "bbr"
	}
	fecMode := strings.ToLower(strings.TrimSpace(c.option.FECMode))
	if fecMode == "" {
		fecMode = "auto"
	}
	harq := true
	if c.option.HARQ != nil {
		harq = *c.option.HARQ
	}
	calibrate := true
	if c.option.Calibrate != nil {
		calibrate = *c.option.Calibrate
	}
	cipherName := strings.ToLower(strings.TrimSpace(c.option.Cipher))
	if cipherName == "" {
		cipherName = "aes-256-gcm"
	}
	cli, err := client.New(client.Config{
		Server:             serverAddr,
		ServerName:         sni,
		ServerID:           c.option.ServerID,
		PSK:                []byte(c.option.PSK),
		Path:               c.option.Path,
		TCPTransport:       c.option.Transport,
		TCPPoolSize:        c.option.PoolSize,
		UDPPoolSize:        c.option.UDPPoolSize,
		MaxPoolSize:        c.option.MaxPoolSize,
		Autoscaler:         scaler,
		InsecureSkipVerify: c.option.SkipCertVerify,
		QUICCC:             quicCC,
		FECMode:            fecMode,
		HARQ:               harq,
		Calibrate:          calibrate,
		QUICLook:           c.option.QUICLook,
		LookName:           strings.TrimSpace(c.option.LookName),
		Cipher:             cipherName,
		UDPPorts:           c.option.UDPPorts,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return c.dialer.DialContext(ctx, network, addr)
		},
		DialPacket: func(ctx context.Context, remote *net.UDPAddr) (net.PacketConn, error) {
			return c.dialer.ListenPacket(ctx, "udp", ":0", remote.AddrPort())
		},
		ResolveUDP: func(ctx context.Context, network, addr string) (*net.UDPAddr, error) {
			return resolveUDPAddr(ctx, network, addr, c.option.IPVersion)
		},
	})
	if err != nil {
		return nil, fmt.Errorf("init chitanda client sdk: %w", err)
	}

	c.client = cli
	return c.client, nil
}

func shouldAutoScale(option *ChitandaOption) bool {
	if option.AutoScale != nil {
		return *option.AutoScale
	}
	if option.MaxPoolSize > 0 && option.MaxPoolSize <= option.PoolSize {
		return false
	}
	return true
}

func transportSupportsAutoScale(transport string) bool {
	switch transport {
	case "h2", "h3", "auto":
		return true
	default:
		return false
	}
}

func (c *Chitanda) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	cli, err := c.getClient()
	if err != nil {
		return nil, err
	}

	targetAddr := metadata.RemoteAddress()
	conn, err := cli.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		return nil, fmt.Errorf("chitanda dial tcp %q: %w", targetAddr, err)
	}

	return NewConn(conn, c), nil
}

func (c *Chitanda) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if c.option.UDP != nil && !*c.option.UDP {
		return nil, errors.New("chitanda: udp is disabled for this node")
	}

	cli, err := c.getClient()
	if err != nil {
		return nil, err
	}
	if metadata != nil {
		if err := c.ResolveUDP(ctx, metadata); err != nil {
			return nil, err
		}
	}

	pconn, err := cli.ListenPacket(ctx)
	if err != nil {
		return nil, fmt.Errorf("chitanda listen udp: %w", err)
	}

	return NewPacketConn(&chitandaICMPPacketConn{PacketConn: pconn}, c), nil
}

type chitandaICMPPacketConn struct {
	net.PacketConn
	deadline chitandaReadDeadline
}

func (c *chitandaICMPPacketConn) Upstream() any {
	return c.PacketConn
}

// ChitandaBatchWrite is deliberately implemented only by this adapter. The
// tunnel must not batch through arbitrary Upstream wrappers, which may enforce
// their own accounting or write policy.
func (c *chitandaICMPPacketConn) ChitandaBatchWrite(payloads [][]byte, addrs []net.Addr) (int, error) {
	if len(payloads) != len(addrs) {
		return 0, errors.New("chitanda: batch payload/address count mismatch")
	}
	if len(payloads) == 0 {
		return 0, nil
	}
	individual := false
	// Validate the whole batch before admitting any prefix to the transport.
	for i, addr := range addrs {
		if err := validateChitandaPacketDestination(payloads[i], addr); err != nil {
			return 0, err
		}
		if target, ok := addr.(*net.UDPAddr); ok && target.Port == 0 {
			individual = true
		}
	}
	if individual {
		return c.writeBatchIndividually(payloads, addrs)
	}
	if bw, ok := c.PacketConn.(interface {
		WriteBatch([][]byte, []net.Addr) error
	}); ok {
		if err := bw.WriteBatch(payloads, addrs); err != nil {
			return 0, err
		}
		var written int
		for _, payload := range payloads {
			written += len(payload)
		}
		return written, nil
	}
	return c.writeBatchIndividually(payloads, addrs)
}

func (c *chitandaICMPPacketConn) writeBatchIndividually(payloads [][]byte, addrs []net.Addr) (int, error) {
	var written int
	for i, payload := range payloads {
		n, err := c.WriteTo(payload, addrs[i])
		written += n
		if err != nil {
			return written, err
		}
	}
	return written, nil
}

func (c *chitandaICMPPacketConn) WriteBatch(payloads [][]byte, addrs []net.Addr) error {
	_, err := c.ChitandaBatchWrite(payloads, addrs)
	return err
}

func (c *chitandaICMPPacketConn) WriteTo(packet []byte, addr net.Addr) (int, error) {
	if err := validateChitandaPacketDestination(packet, addr); err != nil {
		return 0, err
	}
	if target, ok := addr.(*net.UDPAddr); ok && target.Port == 0 {
		return c.PacketConn.WriteTo(packet, &client.ICMPAddr{IP: target.IP})
	}
	return c.PacketConn.WriteTo(packet, addr)
}

func validateChitandaPacketDestination(packet []byte, addr net.Addr) error {
	switch target := addr.(type) {
	case nil:
		return net.InvalidAddrError("nil datagram destination")
	case *net.UDPAddr:
		if target == nil {
			return net.InvalidAddrError("nil UDP destination")
		}
		if target.Port == 0 {
			if target.IP == nil {
				return net.InvalidAddrError("ICMP target IP is required")
			}
			return client.ValidateICMPEchoRequest(packet, target.IP.To4() == nil)
		}
	case *client.ICMPAddr:
		if target == nil || target.IP == nil {
			return net.InvalidAddrError("nil ICMP destination")
		}
	default:
		// Preserve embedding cores' domain address types without calling a
		// method on a typed-nil pointer/slice. Common UDP avoids reflection.
		value := reflect.ValueOf(addr)
		switch value.Kind() {
		case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Chan, reflect.Func, reflect.Interface:
			if value.IsNil() {
				return net.InvalidAddrError("nil datagram destination")
			}
		}
	}
	return nil
}

func (c *chitandaICMPPacketConn) ReadFrom(packet []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(packet)
		if n == 0 && c.deadline.retryTimeout(err, c.PacketConn.SetReadDeadline) {
			continue
		}
		if from, ok := addr.(*client.ICMPAddr); ok && from.IP != nil {
			return n, &net.UDPAddr{IP: from.IP, Port: 0}, err
		}
		return n, addr, err
	}
}

func (c *Chitanda) SupportUDP() bool {
	if c.option.UDP != nil {
		return *c.option.UDP
	}
	return true
}

func (c *Chitanda) SupportICMP() bool {
	if c.option.UDP != nil {
		return *c.option.UDP
	}
	return true
}

func (c *Chitanda) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"type":      C.Chitanda.String(),
		"server":    c.option.Server,
		"port":      c.option.Port,
		"path":      c.option.Path,
		"transport": c.option.Transport,
		"sni":       c.option.SNI,
		"server-id": c.option.ServerID,
		"udp":       c.option.UDP,
	})
}

func (c *Chitanda) Close() error {
	c.initMu.Lock()
	if c.closed {
		c.initMu.Unlock()
		return nil
	}
	c.closed = true
	cli := c.client
	c.client = nil
	c.initMu.Unlock()
	if cli != nil {
		cli.Close()
	}
	return nil
}

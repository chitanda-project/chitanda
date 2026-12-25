#!/usr/bin/env python3
import os
import sys
import shutil


def patch_once(path, marker, changes):
    with open(path, "r", encoding="utf-8") as f:
        content = f.read()
    if marker in content:
        if any(content.count(after) != 1 for _, after in changes):
            raise RuntimeError(f"Incomplete prior integration in {path}")
        return
    for before, after in changes:
        if content.count(before) != 1:
            raise RuntimeError(f"Upstream anchor changed in {path}; refusing a partial UDP integration")
        content = content.replace(before, after, 1)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def replace_unique(content, before, after, description):
    if after in content:
        if content.count(after) != 1 or content.count(before) != 1:
            raise RuntimeError(f"Duplicate {description} registration")
        return content
    if content.count(before) != 1:
        raise RuntimeError(f"Upstream {description} anchor changed; refusing incomplete integration")
    return content.replace(before, after, 1)


def inject_udp_listener(xray_dir):
    # Opt-in packet size only: normal upstream protocols retain their existing
    # allocation strategy. Chitanda must receive the entire authenticated UDP
    # record. Pipe and hub capacities apply globally because ordinary UDP
    # frontends (e.g. Dokodemo) can route into Chitanda.
    udp_go = os.path.join(xray_dir, "app", "proxyman", "inbound", "udp.go")
    with open(udp_go, encoding="utf-8") as f:
        current = f.read()
    if "func (l *udpListener) releaseQueuedPacket(" in current:
        required = (
            "udpHubCapacity           = 8192",
            "udpSessionPipeBufferSize = 4 * 1024 * 1024",
            "packetSize   int32",
            "var largePacket []byte",
            "rawBytes = largePacket",
            "buffer = buf.NewWithSize(int32(max(1, n)))",
            "func (l *udpListener) reserveQueueBytes(",
            "func (l *udpListener) releaseQueuedPacket(",
        )
        if any(current.count(marker) != 1 for marker in required):
            raise RuntimeError(f"Incomplete composed UDP listener integration in {udp_go}")
        return

    patch_once(udp_go, "func (l *udpListener) releaseQueuedPacket(", [
        ('"context"', '"context"\n\t"math/bits"'),
        ("udpHubCapacity           = 256", "udpHubCapacity           = 8192"),
        ("udpSessionPipeBufferSize = 64 * 1024", "udpSessionPipeBufferSize = 4 * 1024 * 1024"),
        (
            "\tl := &udpListener{",
            "\tvar packetSize int32\n"
            "\tif sized, ok := w.handler.Proxy.(interface{ UDPPacketBufferSize() int32 }); ok {\n"
            "\t\tif size := sized.UDPPacketBufferSize(); size > buf.Size && size <= 65535 {\n"
            "\t\t\tpacketSize = size\n"
            "\t\t}\n"
            "\t}\n"
            "\tl := &udpListener{",
        ),
        (
            "\t\trecvOrigDest: recvOrigDest,",
            "\t\trecvOrigDest: recvOrigDest,\n\t\tpacketSize:   packetSize,\n\t\tbudgeted:     true,",
        ),
        (
            "\trecvOrigDest bool\n\tcache        chan *udp.Packet",
            "\trecvOrigDest bool\n\tpacketSize   int32\n\tbudgeted     bool\n\tqueueBytes   int64\n\tqueueDrops   uint64\n\tcache        chan *udp.Packet",
        ),
        (
            "\toobBytes := make([]byte, 256)",
            "\toobBytes := make([]byte, 256)\n\tvar largePacket []byte\n\tif l.packetSize > buf.Size {\n\t\tlargePacket = make([]byte, l.packetSize)\n\t}",
        ),
        (
            "\t\trawBytes := buffer.Extend(buf.Size)",
            "\t\trawBytes := buffer.Extend(buf.Size)\n\t\tif largePacket != nil {\n\t\t\trawBytes = largePacket\n\t\t}",
        ),
        (
            "\t\tbuffer.Resize(0, int32(n))\n\t\tif buffer.IsEmpty() {\n\t\t\tbuffer.Release()\n\t\t\tcontinue\n\t\t}",
            "\t\tif n <= 0 {\n"
            "\t\t\tbuffer.Release()\n"
            "\t\t\tcontinue\n"
            "\t\t}\n"
            "\t\tif !l.reserveQueueBytes(udpPacketBudgetCost(n)) {\n"
            "\t\t\tatomic.AddUint64(&l.queueDrops, 1)\n"
            "\t\t\tbuffer.Release()\n"
            "\t\t\tcontinue\n"
            "\t\t}\n"
            "\t\tif largePacket != nil {\n"
            "\t\t\tbuffer.Release()\n"
            "\t\t\tbuffer = buf.NewWithSize(int32(max(1, n)))\n"
            "\t\t\tcopy(buffer.Extend(int32(n)), rawBytes[:n])\n"
            "\t\t}\n"
            "\t\tbuffer.Resize(0, int32(n))",
        ),
        (
            "\t\tselect {\n\t\tcase l.cache <- payload:\n\t\tdefault:\n\t\t\tpayload.Payload.Release()\n\t\t}",
            "\t\tselect {\n\t\tcase l.cache <- payload:\n\t\tdefault:\n\t\t\tl.releaseQueuedPacket(payload)\n\t\t\tatomic.AddUint64(&l.queueDrops, 1)\n\t\t\tpayload.Payload.Release()\n\t\t}",
        ),
        (
            "\t\tfor packet := range l.cache {\n\t\t\tpacket.Payload.Release()\n\t\t}",
            "\t\tfor packet := range l.cache {\n\t\t\tl.releaseQueuedPacket(packet)\n\t\t\tpacket.Payload.Release()\n\t\t}",
        ),
        (
            "\t\t\tl.handlePacket(packet)",
            "\t\t\tl.releaseQueuedPacket(packet)\n\t\t\tl.handlePacket(packet)",
        ),
        (
            "func (l *udpListener) Addr() net.Addr { return l.conn.LocalAddr() }",
            "var globalUDPQueueBytes int64\n\n"
            "func udpPacketBudgetCost(n int) int64 {\n"
            "\t// Standard buffers retain buf.Size; large native records use the next\n"
            "\t// bytespool size class. Reserve and release exactly the same amount.\n"
            "\treturn int64(max(int(buf.Size), 1<<bits.Len(uint(max(1, n)-1)))) + 128\n"
            "}\n\n"
            "func (l *udpListener) reserveQueueBytes(size int64) bool {\n"
            "\tif !l.budgeted {\n"
            "\t\treturn true\n"
            "\t}\n"
            "\tfor {\n"
            "\t\tused := atomic.LoadInt64(&l.queueBytes)\n"
            "\t\tif size > (16<<20)-used {\n"
            "\t\t\treturn false\n"
            "\t\t}\n"
            "\t\tif atomic.CompareAndSwapInt64(&l.queueBytes, used, used+size) {\n"
            "\t\t\tbreak\n"
            "\t\t}\n"
            "\t}\n"
            "\tfor {\n"
            "\t\tused := atomic.LoadInt64(&globalUDPQueueBytes)\n"
            "\t\tif size > (64<<20)-used {\n"
            "\t\t\tatomic.AddInt64(&l.queueBytes, -size)\n"
            "\t\t\treturn false\n"
            "\t\t}\n"
            "\t\tif atomic.CompareAndSwapInt64(&globalUDPQueueBytes, used, used+size) {\n"
            "\t\t\treturn true\n"
            "\t\t}\n"
            "\t}\n"
            "}\n\n"
            "func (l *udpListener) releaseQueuedPacket(p *udp.Packet) {\n"
            "\tif !l.budgeted || p == nil || p.Payload == nil {\n"
            "\t\treturn\n"
            "\t}\n"
            "\tsize := udpPacketBudgetCost(int(p.Payload.Len()))\n"
            "\tatomic.AddInt64(&l.queueBytes, -size)\n"
            "\tatomic.AddInt64(&globalUDPQueueBytes, -size)\n"
            "}\n\n"
            "func (l *udpListener) queueStats() (int64, uint64) {\n"
            "\treturn atomic.LoadInt64(&l.queueBytes), atomic.LoadUint64(&l.queueDrops)\n"
            "}\n\n"
            "func (l *udpListener) Addr() net.Addr { return l.conn.LocalAddr() }",
        ),
    ])


def inject_xray(xray_dir, chitanda_dir):
    print(f"[*] Injecting Chitanda protocol into Xray-core: {xray_dir}")
    inject_udp_listener(xray_dir)
    inbound_dir = os.path.join(xray_dir, "app", "proxyman", "inbound")
    for fname in sorted(os.listdir(os.path.join(chitanda_dir, "integration", "xray_udp_hub"))):
        if fname.endswith("_test.go"):
            shutil.copy2(
                os.path.join(chitanda_dir, "integration", "xray_udp_hub", fname),
                os.path.join(inbound_dir, fname),
            )
    proxy_dir = os.path.join(xray_dir, "proxy", "chitanda")
    conf_dir = os.path.join(xray_dir, "infra", "conf")
    os.makedirs(proxy_dir, exist_ok=True)
    os.makedirs(conf_dir, exist_ok=True)

    # 1. Copy the adapter and its regression tests into proxy/chitanda/.
    src_integration = os.path.join(chitanda_dir, "integration", "xray")
    for fname in sorted(os.listdir(src_integration)):
        if fname.endswith(".go"):
            src = os.path.join(src_integration, fname)
            dst = os.path.join(proxy_dir, fname)
            shutil.copy2(src, dst)
            print(f"  [+] Copied {fname} -> proxy/chitanda/")

    wire_test = os.path.join(chitanda_dir, "pkg", "client", "h2_wire_contract_test.go")
    with open(wire_test, encoding="utf-8") as f:
        wire_source = f.read()
    if wire_source.count("package client_test\n") != 1:
        raise RuntimeError("unexpected H2 wire contract test package")
    with open(os.path.join(proxy_dir, "h2_wire_contract_test.go"), "w", encoding="utf-8") as f:
        f.write(wire_source.replace("package client_test\n", "package chitanda_test\n", 1))

    # 2. Copy chitanda.go / tsubasa.go -> infra/conf/
    src_conf_dir = os.path.join(chitanda_dir, "integration", "xray_conf")
    for fname in sorted(os.listdir(src_conf_dir)):
        if fname.endswith(".go"):
            shutil.copy2(os.path.join(src_conf_dir, fname), os.path.join(conf_dir, fname))

    # 2b. Copy native Tsubasa adapter and tests into proxy/tsubasa/
    src_tsubasa = os.path.join(chitanda_dir, "integration", "xray_tsubasa")
    if os.path.isdir(src_tsubasa):
        tsubasa_proxy_dir = os.path.join(xray_dir, "proxy", "tsubasa")
        os.makedirs(tsubasa_proxy_dir, exist_ok=True)
        for fname in sorted(os.listdir(src_tsubasa)):
            if fname.endswith(".go") or fname.endswith(".proto"):
                shutil.copy2(os.path.join(src_tsubasa, fname), os.path.join(tsubasa_proxy_dir, fname))
                print(f"  [+] Copied {fname} -> proxy/tsubasa/")

    # 3. Patch infra/conf/xray.go
    xray_conf_go = os.path.join(conf_dir, "xray.go")
    if not os.path.isfile(xray_conf_go):
        raise RuntimeError(f"Missing Xray configuration registry: {xray_conf_go}")
    with open(xray_conf_go, "r", encoding="utf-8") as f:
        content = f.read()
    tls_anchor = '\tif dokodemoConfig, ok := rawConfig.(*DokodemoConfig); ok {'
    tls_registration = '\tif chitandaConfig, ok := rawConfig.(*ChitandaInboundConfig); ok {\n\t\tchitandaConfig.InheritTLS(c.StreamSetting)\n\t}\n'
    content = replace_unique(content, tls_anchor, tls_registration + tls_anchor, "Chitanda TLS inheritance")
    inbound_anchor = '"vless":         func() interface{} { return new(VLessInboundConfig) },'
    outbound_anchor = '"vless":       func() interface{} { return new(VLessOutboundConfig) },'
    has_tsubasa = os.path.isdir(src_tsubasa)
    inbound_reg = '"chitanda":      func() interface{} { return new(ChitandaInboundConfig) },\n\t\t'
    outbound_reg = '"chitanda":    func() interface{} { return new(ChitandaOutboundConfig) },\n\t\t'
    if has_tsubasa:
        inbound_reg += '"tsubasa":       func() interface{} { return new(TsubasaInboundConfig) },\n\t\t'
        outbound_reg += '"tsubasa":     func() interface{} { return new(TsubasaOutboundConfig) },\n\t\t'
    content = replace_unique(content, inbound_anchor, inbound_reg + inbound_anchor, "Chitanda/Tsubasa inbound JSON")
    content = replace_unique(content, outbound_anchor, outbound_reg + outbound_anchor, "Chitanda/Tsubasa outbound JSON")
    with open(xray_conf_go, "w", encoding="utf-8") as f:
        f.write(content)
    print(f"  [+] Verified {xray_conf_go} inbound/outbound JSON loaders")

    # 4. Patch core/creators.go (Xray v26.12+ replaced main/distro/all + common.RegisterConfig)
    creators_go = os.path.join(xray_dir, "core", "creators.go")
    if not os.path.isfile(creators_go):
        raise RuntimeError(f"Missing Xray creator registry: {creators_go}")
    with open(creators_go, "r", encoding="utf-8") as f:
        content = f.read()
    import_anchor = '\t"github.com/xtls/xray-core/proxy/dns"'
    import_reg = '\t"github.com/xtls/xray-core/proxy/chitanda"\n'
    inbound_creator_anchor = '\tserial.GetMessageType((*dokodemo.Config)(nil)):'
    inbound_creator_reg = '\tserial.GetMessageType((*chitanda.InboundConfig)(nil)):                   inboundCreator(chitanda.NewInboundHandler),\n'
    outbound_creator_anchor = '\tserial.GetMessageType((*dns.Config)(nil)):'
    outbound_creator_reg = '\tserial.GetMessageType((*chitanda.OutboundConfig)(nil)):                  outboundCreator(chitanda.NewOutboundHandler),\n'
    if has_tsubasa:
        import_reg += '\t"github.com/xtls/xray-core/proxy/tsubasa"\n'
        inbound_creator_reg += '\tserial.GetMessageType((*tsubasa.InboundConfig)(nil)):                    inboundCreator(tsubasa.NewInboundHandler),\n'
        outbound_creator_reg += '\tserial.GetMessageType((*tsubasa.OutboundConfig)(nil)):                   outboundCreator(tsubasa.NewOutboundHandler),\n'
    content = replace_unique(content, import_anchor, import_reg + import_anchor, "Chitanda/Tsubasa proxy import")
    content = replace_unique(content, inbound_creator_anchor, inbound_creator_reg + inbound_creator_anchor, "Chitanda/Tsubasa inbound creator")
    content = replace_unique(content, outbound_creator_anchor, outbound_creator_reg + outbound_creator_anchor, "Chitanda/Tsubasa outbound creator")
    with open(creators_go, "w", encoding="utf-8") as f:
        f.write(content)
    print(f"  [+] Verified {creators_go} Chitanda/Tsubasa creator registration")

    # 5. Patch go.mod
    go_mod = os.path.join(xray_dir, "go.mod")
    if not os.path.isfile(go_mod):
        raise RuntimeError(f"Missing Xray module: {go_mod}")
    with open(go_mod, "r", encoding="utf-8") as f:
        content = f.read()
    module_name = 'github.com/violetaini/chitanda'
    abs_chitanda = os.path.abspath(chitanda_dir).replace('\\', '/')
    replacement = f"replace {module_name} => {abs_chitanda}"
    requirement = f"{module_name} v0.0.0-unpublished"
    if replacement not in content and module_name not in content:
        content += f"\n{replacement}\n"
        content += f"\nrequire (\n\t{requirement}\n\tgithub.com/quic-go/quic-go v0.61.0\n)\n"
    elif content.count(replacement) != 1 or content.count(requirement) != 1:
        raise RuntimeError("Incomplete or conflicting Chitanda go.mod integration")
    tsubasa_dir = os.path.join(chitanda_dir, "third_party", "tsubasa")
    if os.path.isdir(tsubasa_dir):
        tsubasa_mod = 'github.com/AFK-in-RL/tsubasa'
        abs_tsubasa = os.path.abspath(tsubasa_dir).replace('\\', '/')
        t_replace = f"replace {tsubasa_mod} => {abs_tsubasa}"
        t_require = f"{tsubasa_mod} v0.0.0"
        if t_replace not in content and tsubasa_mod not in content:
            content += f"\n{t_replace}\n\nrequire (\n\t{t_require}\n)\n"
        elif content.count(t_replace) != 1 or content.count(t_require) != 1:
            raise RuntimeError("Incomplete or conflicting Tsubasa go.mod integration")
    with open(go_mod, "w", encoding="utf-8") as f:
        f.write(content)

    print("[*] Injection into Xray-core completed successfully!")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python inject-xray.py <path_to_xray_repo> [path_to_chitanda_repo]")
        sys.exit(1)
    xray_path = sys.argv[1]
    chitanda_path = sys.argv[2] if len(sys.argv) > 2 else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    inject_xray(xray_path, chitanda_path)

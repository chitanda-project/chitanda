#!/usr/bin/env python3
import os
import sys
import shutil
from pathlib import Path


def patch_udp_sender_queue(mihomo_dir):
    """Replace Mihomo's eager fixed channel with a bounded, lazy FIFO."""
    tunnel_go = os.path.join(mihomo_dir, "tunnel", "tunnel.go")
    with open(tunnel_go, "r", encoding="utf-8") as f:
        content = f.read()

    original = "\tsenderCapacity = 128 // chan capacity of PacketSender"
    if content.count(original) != 1:
        raise RuntimeError(f"unexpected Mihomo UDP sender capacity in {tunnel_go}")

    orig_qcap = "\tqueueCapacity  = 64  // chan capacity tcpQueue and udpQueue"
    patched_qcap = "\tqueueCapacity  = 2048 // chan capacity tcpQueue and udpQueue"
    if content.count(orig_qcap) == 1:
        content = content.replace(orig_qcap, patched_qcap, 1)
        with open(tunnel_go, "w", encoding="utf-8") as f:
            f.write(content)
        print(f"  [+] Patched {tunnel_go} queueCapacity=2048")
    elif content.count(patched_qcap) != 1:
        raise RuntimeError(f"unexpected Mihomo UDP ingress queue capacity in {tunnel_go}")

    connection_go = os.path.join(mihomo_dir, "tunnel", "connection.go")
    with open(connection_go, "r", encoding="utf-8") as f:
        content = f.read()

    full_process = (
        "case packet := <-s.ch:\n"
        "\t\t\tif proxy != nil {\n"
        "\t\t\t\tproxy.UpdateWriteBack(packet)\n"
        "\t\t\t}\n"
        "\t\t\ts.processPacket(pc, packet)"
    )
    patched_process = (
        "case <-s.ch.ready:\n"
        "\t\t\tpacket := s.ch.pop()\n"
        "\t\t\tif packet == nil {\n"
        "\t\t\t\tcontinue\n"
        "\t\t\t}\n"
        "\t\t\tif proxy != nil {\n"
        "\t\t\t\tproxy.UpdateWriteBack(packet)\n"
        "\t\t\t}\n"
        "\t\t\ts.processPacket(pc, packet)\n"
        "\t\t\ts.drainBatch(pc, proxy)"
    )

    if full_process in content:
        content = content.replace(full_process, patched_process, 1)

    changes = (
        ("\tch     chan C.PacketAdapter", "\tch     *chitandaPacketQueue"),
        ("ch := make(chan C.PacketAdapter, senderCapacity)", "ch := newChitandaPacketQueue()"),
        ("case packet := <-s.ch:", "case <-s.ch.ready:\n\t\t\tpacket := s.ch.pop()\n\t\t\tif packet == nil {\n\t\t\t\tcontinue\n\t\t\t}"),
        ("\tfor {\n\t\tselect {\n\t\tcase data := <-s.ch:\n\t\t\tdata.Drop() // drop all data still in chan\n\t\tdefault:\n\t\t\treturn // no data, exit goroutine\n\t\t}\n\t}", "\ts.ch.close()"),
        ("\tselect {\n\tcase s.ch <- packet:\n\t\t// put ok, so don't drop packet, will process by other side of chan\n\tcase <-s.ctx.Done():\n\t\tpacket.Drop() // sender closed when putting data to chan\n\tdefault:\n\t\tpacket.Drop() // chan is full\n\t}", "\ts.ch.push(packet)"),
    )
    for before, after in changes:
        if content.count(after) == 1 and before not in content:
            continue
        if before == "case packet := <-s.ch:" and patched_process in content:
            continue
        if content.count(before) != 1 or after in content:
            raise RuntimeError(f"unexpected Mihomo UDP sender implementation in {connection_go}: {before[:48]!r}")
        content = content.replace(before, after, 1)
    with open(connection_go, "w", encoding="utf-8") as f:
        f.write(content)
    print(f"  [+] Patched {connection_go} with bounded lazy UDP queue and batch drainage")


def patch_udp_tracker_batch_accounting(mihomo_dir):
    tracker_go = os.path.join(mihomo_dir, "tunnel", "statistic", "tracker.go")
    with open(tracker_go, "r", encoding="utf-8") as f:
        content = f.read()
    anchor = "func (ut *udpTracker) Close() error {"
    method = (
        "// RecordChitandaBatchUpload accounts bytes sent by the Chitanda batch path.\n"
        "// That path bypasses WriteTo but must preserve the tracker's accounting.\n"
        "func (ut *udpTracker) RecordChitandaBatchUpload(n int) {\n"
        "\tif n <= 0 { return }\n"
        "\tupload := int64(n)\n"
        "\tif ut.pushToManager { ut.manager.PushUploaded(upload) }\n"
        "\tut.UploadTotal.Add(upload)\n"
        "}\n\n"
    )
    if content.count(method) == 1:
        return
    if content.count(anchor) != 1 or "func (ut *udpTracker) RecordChitandaBatchUpload(" in content:
        raise RuntimeError(f"unexpected Mihomo UDP tracker implementation in {tracker_go}")
    with open(tracker_go, "w", encoding="utf-8") as f:
        f.write(content.replace(anchor, method + anchor, 1))
    print(f"  [+] Patched {tracker_go} with batch upload accounting")


def patch_udp_compaction(mihomo_dir):
    """Explicitly detach SOCKS pooled payloads without invalidating WriteBack."""
    changes = (
        ("listener/socks/utils.go", "func (c *packet) Data() []byte {", '''// CompactChitandaData preserves endpoint state while recycling only data.
func (c *packet) CompactChitandaData() {
    if c.put == nil || cap(c.payload) <= max(2048, 2*len(c.payload)) { return }
    data := make([]byte, len(c.payload))
    copy(data, c.payload)
    put := c.put
    c.payload, c.put = data, nil
    put()
}

func (c *packet) Data() []byte {'''),
        ("constant/adapters.go", "func (s *packetAdapter) Metadata() *Metadata {", '''func (s *packetAdapter) CompactChitandaData() {
    if compact, ok := s.UDPPacket.(interface{ CompactChitandaData() }); ok { compact.CompactChitandaData() }
}

func (s *packetAdapter) Metadata() *Metadata {'''),
    )
    for relative, before, after in changes:
        path = os.path.join(mihomo_dir, relative)
        with open(path, encoding="utf-8") as f:
            content = f.read()
        if content.count(after) == 1:
            continue
        if content.count(before) != 1 or "func (" + ("c *packet" if relative.startswith("listener") else "s *packetAdapter") + ") CompactChitandaData()" in content:
            raise RuntimeError(f"unexpected UDP ownership hook in {path}")
        with open(path, "w", encoding="utf-8") as f:
            f.write(content.replace(before, after, 1))


def patch_tun_icmp_route(mihomo_dir):
    prepare_go = os.path.join(mihomo_dir, "listener", "sing_tun", "prepare.go")
    with open(prepare_go, "r", encoding="utf-8") as f:
        content = f.read()
    original = '\t\tlog.Infoln("[ICMP] %s %s --> %s using DIRECT", network, source, destination)'
    patched = (
        '\t\taction, handled, valid, err := h.prepareChitandaICMP(source.Addr, destination.Addr, routeContext, timeout)\n'
        '\t\tif handled {\n'
        '\t\t\treturn action, err\n'
        '\t\t}\n' + original
    )
    direct = "\t\treturn directRouteDestination, nil"
    tracked = "\t\treturn trackICMPDestination(directRouteDestination, valid), nil"
    if content.count(patched) == 1 and content.count(tracked) == 1:
        return
    if content.count(original) != 1 or content.count(direct) != 1 or "h.prepareChitandaICMP" in content:
        raise RuntimeError(f"unexpected Mihomo ICMP route in {prepare_go}")
    with open(prepare_go, "w", encoding="utf-8") as f:
        f.write(content.replace(original, patched, 1).replace(direct, tracked, 1))


def patch_tun_icmp_invalidation(mihomo_dir):
    tunnel_go = os.path.join(mihomo_dir, "tunnel", "tunnel.go")
    with open(tunnel_go, encoding="utf-8") as f:
        content = f.read()
    mode = "func SetMode(m TunnelMode) {\n\tmode = m\n}"
    changes = [(mode, "func SetMode(m TunnelMode) {\n\tif mode != m {\n"
                      "\t\tmode = m\n\t\ticmpRouteGeneration.Add(1)\n\t}\n}")]
    for assignment in ("subRules = newSubRule", "providers = newProviders"):
        end = "\n\tconfigMux.Unlock()"
        changes.append((assignment + end, assignment + "\n\ticmpRouteGeneration.Add(1)" + end))
    for before, after in changes:
        if content.count(after) == 1:
            continue
        if content.count(before) != 1:
            raise RuntimeError(f"unexpected Mihomo ICMP invalidation hook in {tunnel_go}: {before}")
        content = content.replace(before, after, 1)
    with open(tunnel_go, "w", encoding="utf-8") as f:
        f.write(content)


def patch_tun_icmp_rule_selection(mihomo_dir):
    # Synthetic TUN ICMP has zero ports. Keep an explicitly selected but
    # UDP-disabled node visible to the ICMP opener so it fails closed; Mihomo's
    # generic UDP filter would otherwise skip it and fall back to DIRECT.
    tunnel_go = os.path.join(mihomo_dir, "tunnel", "tunnel.go")
    with open(tunnel_go, "r", encoding="utf-8") as f:
        content = f.read()
    original = "if metadata.NetWork == C.UDP && !adapter.SupportUDP() {"
    patched = (
        "if metadata.NetWork == C.UDP && !adapter.SupportUDP() && "
        "!(metadata.Type == C.TUN && metadata.SrcPort == 0 && metadata.DstPort == 0) {"
    )
    if content.count(patched) == 1:
        return
    if content.count(original) != 1:
        raise RuntimeError(f"unexpected Mihomo UDP rule filter in {tunnel_go}")
    with open(tunnel_go, "w", encoding="utf-8") as f:
        f.write(content.replace(original, patched, 1))


def patch_automatic_health(mihomo_dir, chitanda_dir):
    """Keep manual API tests separate from scheduled/failure-triggered checks."""
    source = Path(chitanda_dir) / "integration" / "mihomo" / "health"
    root = Path(mihomo_dir)
    changes = {
        "adapter/provider/healthcheck.go": [
            ("\tsingleDo       *singledo.Single[struct{}]\n",
             "\tsingleDo       *singledo.Single[struct{}]\n\tmanualDo       *singledo.Single[struct{}]\n"),
            ("\t\tsingleDo:       singledo.NewSingle[struct{}](time.Second),\n",
             "\t\tsingleDo:       singledo.NewSingle[struct{}](time.Second),\n"
             "\t\tmanualDo:       singledo.NewSingle[struct{}](time.Second),\n"),
            ("func (hc *HealthCheck) check() {\n",
             "func (hc *HealthCheck) check() {\n"
             "\thc.runCheck(C.WithAutoHealth(hc.ctx), hc.singleDo)\n}\n\n"
             "func (hc *HealthCheck) runCheck(ctx context.Context, group *singledo.Single[struct{}]) {\n"),
            ("hc.singleDo.Do(", "group.Do("),
            ("hc.execute(b, hc.url,", "hc.execute(ctx, b, hc.url,"),
            ("hc.execute(b, url,", "hc.execute(ctx, b, url,"),
            ("func (hc *HealthCheck) execute(b ", "func (hc *HealthCheck) execute(parent context.Context, b "),
            ("context.WithTimeout(hc.ctx, hc.timeout)", "context.WithTimeout(parent, hc.timeout)"),
        ],
        "adapter/provider/provider.go": [
            ("func (bp *baseProvider) HealthCheck() {\n\tbp.healthCheck.check()\n}",
             "func (bp *baseProvider) HealthCheck() {\n"
             "\thc := bp.healthCheck\n\thc.runCheck(hc.ctx, hc.manualDo)\n}\n\n"
             "func (bp *baseProvider) AutomaticHealthCheck() {\n\tbp.healthCheck.check()\n}"),
        ],
        "adapter/outboundgroup/groupbase.go": [
            ("\t\t\tproxyProvider.HealthCheck()\n",
             "\t\t\tif auto, ok := proxyProvider.(interface{ AutomaticHealthCheck() }); ok {\n"
             "\t\t\t\tauto.AutomaticHealthCheck()\n"
             "\t\t\t} else {\n\t\t\t\tproxyProvider.HealthCheck()\n\t\t\t}\n"),
        ],
    }
    pending = {}
    for relative, replacements in changes.items():
        path = root / relative
        text = path.read_text(encoding="utf-8")
        for old, new in replacements:
            if text.count(new) == 1 and text.count(old) == new.count(old):
                continue
            if text.count(old) != 1 or new in text:
                raise RuntimeError(f"unexpected Mihomo health check hook in {relative}: {old!r}")
            text = text.replace(old, new, 1)
        pending[path] = text
    for path, text in pending.items():
        path.write_bytes(text.encode("utf-8"))
    shutil.copyfile(source / "auto_health.go.in", root / "constant" / "chitanda_health.go")
    shutil.copyfile(source / "auto_health_test.go.in", root / "adapter/provider/chitanda_health_test.go")


def inject_mihomo(mihomo_dir, chitanda_dir):
    print(f"[*] Injecting Chitanda adapter into Mihomo: {mihomo_dir}")
    patch_automatic_health(mihomo_dir, chitanda_dir)
    patch_udp_sender_queue(mihomo_dir)
    patch_udp_compaction(mihomo_dir)
    patch_udp_tracker_batch_accounting(mihomo_dir)
    patch_tun_icmp_rule_selection(mihomo_dir)
    patch_tun_icmp_invalidation(mihomo_dir)
    adapter_dir = os.path.join(mihomo_dir, "adapter", "outbound")
    constant_dir = os.path.join(mihomo_dir, "constant")
    
    os.makedirs(adapter_dir, exist_ok=True)
    
    # 1. Copy chitanda.go into adapter/outbound/
    src_adapter = os.path.join(chitanda_dir, "integration", "mihomo", "chitanda.go")
    dst_adapter = os.path.join(adapter_dir, "chitanda.go")
    shutil.copy2(src_adapter, dst_adapter)
    print(f"  [+] Copied {src_adapter} -> {dst_adapter}")
    wire_test = os.path.join(chitanda_dir, "pkg", "client", "h2_wire_contract_test.go")
    with open(wire_test, encoding="utf-8") as f:
        wire_source = f.read()
    if wire_source.count("package client_test\n") != 1:
        raise RuntimeError("unexpected H2 wire contract test package")
    with open(os.path.join(adapter_dir, "chitanda_h2_wire_contract_test.go"), "w", encoding="utf-8") as f:
        f.write(wire_source.replace("package client_test\n", "package outbound_test\n", 1))
    for fname in sorted(os.listdir(os.path.dirname(src_adapter))):
        if fname.endswith(".go") and fname != "chitanda.go":
            shutil.copy2(os.path.join(os.path.dirname(src_adapter), fname), os.path.join(adapter_dir, fname))
    for src, dst in (
        (os.path.join(chitanda_dir, "integration", "mihomo_tunnel", "chitanda_sender_queue.go"),
         os.path.join(mihomo_dir, "tunnel", "chitanda_sender_queue.go")),
        (os.path.join(chitanda_dir, "integration", "mihomo_tunnel", "chitanda_sender_queue_test.go"),
         os.path.join(mihomo_dir, "tunnel", "chitanda_sender_queue_test.go")),
        (os.path.join(chitanda_dir, "integration", "mihomo_tunnel", "chitanda_icmp.go"),
         os.path.join(mihomo_dir, "tunnel", "chitanda_icmp.go")),
        (os.path.join(chitanda_dir, "integration", "mihomo_tunnel", "chitanda_icmp_test.go"),
         os.path.join(mihomo_dir, "tunnel", "chitanda_icmp_test.go")),
        (os.path.join(chitanda_dir, "integration", "mihomo_sing_tun", "chitanda_icmp.go"),
         os.path.join(mihomo_dir, "listener", "sing_tun", "chitanda_icmp.go")),
        (os.path.join(chitanda_dir, "integration", "mihomo_sing_tun", "chitanda_icmp_test.go"),
         os.path.join(mihomo_dir, "listener", "sing_tun", "chitanda_icmp_test.go")),
    ):
        shutil.copy2(src, dst)
    patch_tun_icmp_route(mihomo_dir)
    src_tests = os.path.join(chitanda_dir, "integration", "mihomo_config")
    if os.path.isdir(src_tests):
        for fname in sorted(os.listdir(src_tests)):
            if fname.endswith("_test.go"):
                shutil.copy2(os.path.join(src_tests, fname), os.path.join(mihomo_dir, "config", fname))
    for fname in sorted(os.listdir(os.path.join(chitanda_dir, "integration", "mihomo_socks"))):
        if fname.endswith("_test.go"):
            shutil.copy2(os.path.join(chitanda_dir, "integration", "mihomo_socks", fname), os.path.join(mihomo_dir, "listener", "socks", fname))
    
    # 2. Patch constant/adapters.go
    adapters_go = os.path.join(constant_dir, "adapters.go")
    if os.path.exists(adapters_go):
        with open(adapters_go, "r", encoding="utf-8") as f:
            content = f.read()
        if '\tChitanda\n' not in content:
            if content.count('\tShadowsocks\n') != 1 or content.count('case Shadowsocks:') != 1:
                raise RuntimeError(f"unexpected Mihomo protocol enum in {adapters_go}")
            content = content.replace(
                '\tShadowsocks\n',
                '\tChitanda\n\tShadowsocks\n',
                1
            )
            content = content.replace(
                'case Shadowsocks:',
                'case Chitanda:\n\t\treturn "Chitanda"\n\tcase Shadowsocks:',
                1
            )
            with open(adapters_go, "w", encoding="utf-8") as f:
                f.write(content)
            print(f"  [+] Patched {adapters_go} with Chitanda enum and Stringer")
        elif 'case Chitanda:' not in content:
            raise RuntimeError(f"incomplete Chitanda protocol enum in {adapters_go}")
            
    # 3. Patch adapter/parser.go
    parser_go = os.path.join(mihomo_dir, "adapter", "parser.go")
    if os.path.exists(parser_go):
        with open(parser_go, "r", encoding="utf-8") as f:
            content = f.read()
        if '"chitanda"' not in content:
            target_hook = 'case "ss":'
            new_hook = '''case "chitanda":
		chitandaOption := &outbound.ChitandaOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, chitandaOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewChitanda(*chitandaOption)
	case "ss":'''
            content = content.replace(target_hook, new_hook, 1)
            with open(parser_go, "w", encoding="utf-8") as f:
                f.write(content)
            print(f"  [+] Patched {parser_go} with Chitanda decoder")
            
    # 4. Patch go.mod
    go_mod = os.path.join(mihomo_dir, "go.mod")
    if os.path.exists(go_mod):
        with open(go_mod, "r", encoding="utf-8") as f:
            content = f.read()
        module_name = 'github.com/violetaini/chitanda'
        if module_name not in content:
            abs_chitanda = os.path.abspath(chitanda_dir).replace('\\', '/')
            content += f"\nreplace {module_name} => {abs_chitanda}\n"
            content += f"\nrequire (\n\t{module_name} v0.0.0-unpublished\n\tgithub.com/quic-go/quic-go v0.59.0\n)\n"
            with open(go_mod, "w", encoding="utf-8") as f:
                f.write(content)
            print(f"  [+] Patched {go_mod} with replace {module_name} => {abs_chitanda}")
            
    print("[*] Injection into Mihomo completed successfully!")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python inject-mihomo.py <path_to_mihomo_repo> [path_to_chitanda_repo]")
        sys.exit(1)
    mihomo_path = sys.argv[1]
    chitanda_path = sys.argv[2] if len(sys.argv) > 2 else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    inject_mihomo(mihomo_path, chitanda_path)

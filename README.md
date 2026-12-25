<div align="center">

<img src="https://raw.githubusercontent.com/chitanda-project/chitanda/main/public/avatar.webp" alt="Chitanda" width="120" />

# **Chitanda (千反田)**

### 高性能・探知耐性プライベートセキュア転送プロトコル

[![Release](https://img.shields.io/github/v/release/chitanda-project/chitanda?color=blue&style=flat-square)](https://github.com/chitanda-project/chitanda/releases)
[![Build](https://github.com/chitanda-project/chitanda/actions/workflows/build-mihomo-stable.yml/badge.svg)](https://github.com/chitanda-project/chitanda/actions)
[![License](https://img.shields.io/badge/License-GPL--3.0%20%2F%20MIT-green?style=flat-square)](LICENSE)
[![Official Website](https://img.shields.io/badge/Official-chitanda.net-blue?style=flat-square)](https://chitanda.net)

</div>

> [!WARNING]
> ### ⚠️ 免責事項 (Disclaimer)
> 本プロジェクトおよび関連リソースは、学術研究、ネットワークセキュリティ検証、および正当な管理運用を目的として公開・提供されています。
> 
> 1. **法令遵守の義務**：本ソフトウェアおよび関連コードを利用する際は、**必ずご利用者ご自身の所在国・地域の法令および規則を遵守してください**。
> 2. **利用の禁止**：本ソフトウェアの利用が所在国または地域の法令・規則に違反する場合、**いかなる目的であっても本ソフトウェアのダウンロード、インストール、実行、および二次配布を行わないでください**。
> 3. **免責条項**：開発者およびプロジェクト保守管理者は、本ソフトウェアの使用、誤用、またはそれに関連して生じたいかなる損害、法的紛争、および責任についても一切の責任を負いません。

---


Chitanda は、セルフホスト（自前運用）サーバー環境向けに設計された、高パフォーマンスかつ探知耐性（Anti-Probing）に優れた Go 言語製プロキシ転送プロトコルです。モジュール化されたサーバー実装、組み込み可能なクライアント SDK（Go 標準の `net.Conn` および `net.PacketConn` インターフェースを提供）、およびダイレクト接続用ベンチマークツールを備えています。

現在、メインラインでは **5 種類のトランスポートキャリア（Transport Carriers）** をサポートしています。パブリックインターネット向け推奨の **`h2`（TLS 1.3 + HTTP/2 ストリーム多重化）**、IEPL / IPLC 専用線・高速中継向けに限界スループットを追求した **`stream`（RawStream 独自 TCP）**、さらに **`h3`**、**`auto`**、および IP 直指定モード **`h1`**（エイリアス: `plain-h1`）を提供します。

- 📖 **[詳細設定マニュアル・仕様書 (docs/CONFIGURATION.md)](docs/CONFIGURATION.md)**
- ⚡ **[5大トランスポートモード仕様 (TRANSPORT_MODES.md)](TRANSPORT_MODES.md)**
- 📁 **[設定例ディレクトリ (Examples)](examples/)**
- 📦 **[GitHub 自動ビルドバイナリ (Releases)](https://github.com/chitanda-project/chitanda/releases)**

### 主なアップデートまとめ（2026-12-25：Xray v26.12.22 + BBR + Wire v3 + デュアルスタック + ネイティブ Tsubasa + SIMD/VAES）

- **Xray-core `v26.12.22` への移行**：削除された `main/distro/all` と `common.RegisterConfig` を `core/creators.go` へ移行。`udpListener` のキューイング／デキュー／破棄／クローズ drain の 4 経路でメモリ予算計上を厳密に統一し、キャンセルコンテキストとダイヤル経路を保持。
- **H3 / QUIC の BBR 輻輳制御をデフォルト化**：`pkg/bbr` と `scripts/patch-bbr.go` を追加（BBRv1 ステートマシン + BBRv2 型の極端なパケットロス保護：1 ラウンドのロス率 ≥ 20% 時に `inflightHi` を緩やかに調整）。Xray Core および Mihomo（Stable / Alpha）の `vendor/github.com/quic-go/quic-go/` **双方で初期接続・パスマイグレーションともにデフォルトで BBR を有効化**。環境変数 `CHITANDA_QUIC_CC=cubic` または設定 `quic_cc: "cubic"` で Cubic へフォールバック可能。
- **PlainUDP Wire v3 + サーバー側デュアルスタック自動判別**：
  - 単一ポートで Wire v2（`XChaCha20-Poly1305`）、Wire v3（`AES-256-GCM / VAES`）、`QUIC Look`（両暗号方式対応）、および `CalibProbe` / `PathProbe` / `Frag` 制御フレームを同時受け入れ。`sessionID` ごとに暗号方式とフレーミングを記憶して応答するため、既存クライアントとの無停止移行が可能。
  - **デフォルト有効の最適化（Xray / Mihomo / パネル共通）**：`quic_cc: "bbr"`、`fec_mode: "auto"`（無ロス時オーバーヘッド 0 の適応型）、`harq: true`（必要時の選択的補完）、`calibrate: true`（Drop-Window / PMTU 自動測定）、`cipher: "aes-256-gcm"`（VAES ハードウェアアクセラレーション、非対応 CPU は自動で AES-NI にフォールバック）。
  - **`quic_look` はデフォルト無効（オプトイン）**：Chrome QUIC v1 Initial（X25519 + ML-KEM-768）＋ Short-Header 偽装と 3× アンチアンプリフィケーション付き HTTP/3 サイトフォールバックは、設定で明示的に有効化した時のみ動作。
- **SIMD / VAES ハードウェアアクセラレーション**：
  - `internal/fec/`：SSSE3 / AVX2 / GFNI-256 / GFNI-512 / ARM64 NEON / EOR3 GF(256) カーネルを実装（Hygon C86-3G 実測で AVX2 **14.6 GB/s** vs 純 Go 1.45 GB/s、約 **10.1×** 高速化・0 allocs/op）。
  - `internal/vaes/`：AVX-512 / AVX2 VAES + VPCLMULQDQ による AES-256-GCM 高速化カーネル（CPU 自動検出・AES-NI フォールバック）。
- **Xray Core へのネイティブ `tsubasa` 統合**：`Build Xray Core` に `third_party/tsubasa`、`proxy/tsubasa`、`infra/conf/tsubasa.go`（マルチユーザー、QUIC Look、GF(256) FEC/HARQ、マルチパスアウトバウンド対応）を組み込み、`-race` 回帰テストを通過。*（注：上流の `MetaCubeX/mihomo` は現時点で `tsubasa` に未対応のため、Mihomo 側は Chitanda BBR / Wire v3 / VAES のみ対応。）*
- **Mihomo アダプターの Wire v3 / VAES オプション対応**：`integration/mihomo/chitanda.go` で `quic-cc`、`fec-mode`、`harq`、`calibrate`、`quic-look`、`look-name`、`cipher`、`udp-ports` をサポート。
- **`3x-ui` ブランチ同期更新**：同梱カーネルを `chitanda v26.12.22`（BBR デフォルト・Wire v3・SIMD/VAES・ネイティブ `tsubasa` 入り）に更新し、Chitanda Wire v3 / BBR および `tsubasa` のインバウンド／アウトバウンド GUI フォーム、マルチユーザー管理、`tsubasa://`・JSON サブスクリプションを追加。
- **CI を Node 24 対応バージョンへ更新**：`checkout@v7`、`setup-go@v7`、`setup-python@v7`、`action-gh-release@v3`（`clobber` は `overwrite_files: true` へ移行）。

### RawStream 关闭与按需缓冲（2026-10-16 第三轮）

- 统一监听器和嵌入式接入的生命周期：关闭时中断待决握手，等待已接纳的 handler 完成，并封闭 Add/Wait 竞态窗口。
- RawStream 的加密记录缓冲按实际 I/O 分配；小流量连接不再预占 bulk 缓冲，不改变密文、分块、flush 或拥塞策略。
- 纠正历史文档中已失效的 250ms 强制截断与裸零长度 EOF 描述。复现、基准、验收与生产日志边界见 [第三轮记录](docs/REPAIR_ACCEPTANCE_2026-10-16_R3.md)。

### TCP/UDP 缓冲优化与关闭复查（2026-10-16 第二轮）

- 修复独立 Plain-UDP 在解密期间取消时晚入队、worker 已退出导致预算和报文滞留的问题；接收循环结束生产后再关闭队列、排空并回收。
- 独立 UDP 队列不再每包保留 64 KiB 接收 scratch，按保守分配粒度计费；Xray UDP 读取改为有明确归还边界的 Buffer 租约，减少一次载荷复制。
- H2/H3/auto 的 TCP DATA 帧按调用借用分级缓冲，不为每帧重新分配，也不让空闲连接各自持有大块 scratch。RawStream TCP 的分块/拥塞策略未变。
- 本机串行/并行微基准、适用路径与生产日志边界见 [第二轮记录](docs/REPAIR_ACCEPTANCE_2026-10-16_R2.md)。这些局部结果不是 WAN 吞吐或零丢包承诺；没有部署生产。

### 写队列清理与并发接纳修复（2026-10-16）

- 修复可恢复写超时之后，底层报错/关闭时排队请求仍持有 64 KiB 缓冲的问题；退出时先唤醒调用者，再与提交互斥清理，避免晚入队和等待环。
- RawStream 服务端改为原子预留连接配额，修复并发握手突破最大连接数的竞态，并在握手池拒绝时归还预留。
- 涉及 H2 客户端、Xray H3 入站的共用写适配器及 stream 服务端接纳，不改线上格式、密钥派生或拥塞控制；并非已证明的 HKT 探测超时根因。
- 复现、验收和生产只读检查边界见 [本轮记录](docs/REPAIR_ACCEPTANCE_2026-10-16.md)。没有部署生产或调整健康检查，也不宣称 WAN 吞吐提升。

### 链式转发与生命周期修复（2026-10-15 第四轮）

- 修复 H3 物理载体成功建连后撤销嵌入拨号上下文，导致 Xray `proxySettings` 下 H3 TCP 及 h2/h3/auto UDP 不可用的问题；保留路由值，载体关闭时统一释放。
- Mihomo 适配器关闭后不再复活客户端；UDP 单包/整批写入拒绝 nil、typed-nil 地址，并在整批接纳前完成验证。
- 五模式真实链式转发、多逻辑流、扩池预热与关闭/非法输入回归见 [第四轮验收](docs/REPAIR_ACCEPTANCE_2026-10-15_R4.md)。无线上格式变化，本轮主要随客户端更新；不包含生产健康检查参数调整或 WAN 吞吐提升承诺。

### 补充修复（2026-10-15 第二轮验收）

后续 H3 UDP 生命周期补修及验收更正：客户端/物理 QUIC 连接关闭后显式撤销待决 Datagram 读取；原版与 patched 依赖分开验收，见 [第三轮记录](docs/REPAIR_ACCEPTANCE_2026-10-15_R3.md)。第二轮 Xray 发布被回归门禁拦截，并非已完成发布。

- `stream` / `h1` / `plain-h1` 的客户端关闭现在会回收活动 TCP、原生 UDP，并取消待决解析、拨号和握手；晚返回的连接不再逃逸。保留 RawStream 批量写、认证半关闭和链式拨号上下文的正确交接。
- Xray UDP 入站先处理并释放与 EOF/错误一起返回的末批数据，再处理错误；覆盖原生 UDP 和 h2/h3/auto 的 H3 外层接收。
- Plain-UDP 按地址类型校验长度，修复短域名搭配空/小报文被误拒绝的问题，未放松认证、时间或重放检查。
- 无线上格式或密钥派生变化，可分步升级客户端 SDK/Mihomo 与 Xray 服务端。具体证据及边界见 [第二轮修复验收](docs/REPAIR_ACCEPTANCE_2026-10-15_R2.md)；推送/打包不等于生产部署。

### 更新范围（2026-10-15 边界与接入修复）

- 修复 H1 分块读取在 deadline 后丢失部分输入、认证前响应头缺少字节上限、Plain-UDP 响应在合法时钟回拨时误丢，以及 Xray UDP 批量写绕过 deadline/关闭入口。
- H2 显式设置 64MiB 接收窗口；官方打包使用经实际 SETTINGS / DATA padding 验证的 patched `http2legacy` 路径。Go 1.27 默认源码构建也保留大窗口，但不宣称具备自定义 padding；只加 build tag 而不使用 patched 依赖同样不够。
- RawStream 合并同一次调用内的碎片，Xray TCP 读取使用有生命周期约束的缓冲租约；不新增单流条带化，不以微基准替代公网速率。
- SDK 两种 H2 构建的 Linux race、Xray/Mihomo 接入回归与 amd64/arm64 交叉编译通过。发布新增原始内核哈希和 OpenClash tar 解包 smoke 门禁；验收范围及未完成项见 [2026-10-15 修复记录](docs/REPAIR_ACCEPTANCE_2026-10-15.md)。
- 相对 2026-10-14 版本不改变线上格式或密钥派生。客户端、Xray 服务端应分别更新对应修复；本轮不部署生产节点，也不修改路由器、Realm 或生产凭据。

### 更新范围（2026-10-14 UDP 响应与生命周期修复）

- 客户端：修复原生 UDP 跨关联序号导致的合法乱序误丢包；H3 关闭/缩容后禁止拨号并主动撤销建连；H2 关闭管理的活动流，安全复用读取缓冲；H1 合并 chunk 写入。
- 服务端：H3、独立 Plain-UDP 与 Xray 原生路由统一目标配额，涵盖创建中资源；H3 目标建连不持共享表锁；最小服务环境保留持久重放目录，不退回临时/内存状态。
- 本次不改变线上格式和密钥派生。客户端、服务端各需更新对应修复；推送/打包不等于部署。多 carrier 不等于单流聚合，也不保证公网零丢包或跑满。
- 五模式真实 Xray TCP/UDP、四流并发、6 秒空闲恢复及 SDK Linux race 验收范围见 [2026-10-14 修复记录](docs/REPAIR_ACCEPTANCE_2026-10-14.md)。

### 更新范围（2026-10-13 TCP/UDP 断线回归修复）

**修复涉及双端：Mihomo 客户端 + Xray 服务端。**

| 更新位置 | 修复内容 | 应更新的组件 |
| --- | --- | --- |
| 客户端 | QUIC 连接超时直接交给上层处理，避免 UDP 在失效关联上持续重试 | Mihomo 内核；使用该内核的 CMFA、Verge、OpenClash 等需更新内核或相应新版应用 |
| 服务端 | 关闭一个入站只释放其持有的一份共享重放缓存引用，保留其他入站的 TCP/UDP 接纳能力 | Xray 服务端内核；本次未修改 Xray 客户端出站逻辑 |

本次补丁相对 `157f4d4` **没有改变线上协议格式或密钥派生，可分步更新双端**；只更新一端只能修复对应一端的问题。若从 `157f4d4` 之前升级，仍须遵守下方非空 `server-id` 的原生 UDP 双端升级要求。代码推送与自动构建不等于实际服务器或客户端已安装更新。

修复前失败、修复后通过的回归测试与适用条件见 [断线检查报告](docs/DISCONNECTION_AUDIT_2026-10-13.md)。

### 升级注意（2026-10-13 重放、UDP 队列与接入修复）

- `stream` / `h1` 的 Plain-UDP 现将非空 `server-id` 纳入密钥派生：客户端和服务端必须使用相同 ID 并一起升级。不自动试旧密钥；空 ID 保留旧格式，但不提供跨节点身份隔离。每个节点应设置唯一、稳定的 ID。
- Xray 默认将重放状态保存在共享文件并先 `Sync` 后转发：Linux 下若未显式设置 `CHITANDA_STATE_DIR` 或 `replay_file`，默认优先使用 `tmpfs` 运行时目录（root 为 `/run/chitanda-replay`，非 root 为 `$XDG_RUNTIME_DIR/chitanda-replay`）以消除虚拟盘 `fsync` 抖动，不可用时回退至账号持久目录；如需整机重启/断电后仍保留防重放记录，请显式设置 `CHITANDA_STATE_DIR`（如 `/var/lib/chitanda/replay`）。多个同进程入站共享状态。服务重启后已接纳的 UDP 时间桶拒绝再次转发，旧关联可能短暂丢包，新关联可立即建立。勿在重启/升级时清空状态文件。
- QUIC/H3 接收队列、Xray Hub/虚拟连接和原生 UDP 路由加入资源预算与丢弃计数；Mihomo 修复真实 SOCKS 大缓冲占用及 deadline 刷新。扩容不是“任意网络零丢包”保证。
- 修复与验收边界见 [2026-10-13 修复记录](docs/REPAIR_ACCEPTANCE_2026-10-13.md)。

### 升级注意（2026-09-15 接入与安全修复）

- **RawStream / H1 客户端与服务端需要一起升级**：EOF 改为 AEAD 认证记录，不再把未认证的零长度或传输截断视为正常结束；不提供不安全的自动降级。
- H2/H3 使用协商的 HALF_CLOSE 帧，允许对端结束发送后继续上传；不再使用 250ms 强制截断。
- Xray 的 H3（含 h2/auto 的 H3 UDP）必须配置 `cert_file` / `key_file`，或继承 `streamSettings.tlsSettings.certificates` 中的文件证书对。`stream` / `h1` 不需要证书。TLS ticket 使用服务端独立密钥，重启后旧 ticket 回退完整握手。
- TCP/UDP 拨号、H3 UDP 目标转发遵守 Xray 路由；Mihomo 会校验 `dialer-proxy`。完整修复与验收范围见 [接入修复说明](docs/INTEGRATION_FIXES_2026-09-15.md)。
- CI 后续修复：原生 UDP 工作线程与解析器设置之间增加同步，修复 `TestStreamServer_NativeUDP_Echo` 检出的数据竞争；不改变线上报文格式。

---

## 1. トランスポートキャリア・マトリクス (Transport Carrier Matrix)

```text
                             アプリケーション層 / プロキシコア / クライアント SDK
                                                  │
                                            pkg/client SDK
                      ┌───────────────────────────┼───────────────────────────┐
                      ▼                           ▼                           ▼
            【TLS / ドメイン（公網推奨）】     【専用線 / 高速中継（高スループット）】   【IP直指定 / 証明書不要（実験的）】
               h2 (推奨) / h3 / auto                    stream                         h1 (plain-h1)
    ┌─────────────────┬──────────────────┐ ┌──────────────────────────┐ ┌───────────────────────┬───────────────────────┐
    │ TCP: H2/H3 多重化 │ UDP: H3 Datagram │ │ TCP: RawStream (AES-GCM) │ │ TCP: H1 全二重 AEAD   │ UDP: Plain-UDP Datagram│
    └─────────────────┴──────────────────┘ └─────────────┬────────────┘ └───────────────────────┴───────────────────────┘
                      │                                  │                                       │
                      └──────────────────────────────────┼───────────────────────────────────────┘
                                                         ▼
                                                cmd/chitanda-server
```

| モード | TCP 転送方式 | UDP 転送方式 | 0-RTT 対応 | 主な特徴と推奨ユースケース |
| :--- | :--- | :--- | :---: | :--- |
| **`h2`** | TLS 1.3 + HTTP/2 多重化 | H3 QUIC Datagram (RFC 9221) | ✅ (プール流用 0-RTT) | **パブリックインターネット推奨**。単一/複数 TCP 物理接続のコネクションプール多重化。高スループット、極めて低い CPU 負荷、成熟した検閲耐性を実現。 |
| **`stream`** | RawStream TCP (AES-128-GCM) | `plain-udp` ネイティブ AEAD データグラム | ✅ (0-RTT OPEN 動的パディング) | **IEPL / IPLC 専用線および高速中継推奨**。シングルスレッドで最大 2,000 MB/s（ヒープ割り当てゼロ）のスループット。アクティブプローブ完全無効化（未認証プローブは即座に切断、Web 応答なし）。ServerID によるクロスノードリプレイ攻撃防御。 |
| **`h3`** | TLS 1.3 + QUIC Stream + HTTP/3 | H3 QUIC Datagram (RFC 9221) | ✅ (セッション再開 0-RTT) | ネイティブ QUIC による Head-of-Line ブロッキング完全排除。パケットロスや不安定なネットワーク環境への耐性。永続化 Session Ticket 0-RTT に対応。 |
| **`auto`** | H2 優先 $\leftrightarrow$ 障害時自動 H3 フォールバック | H3 QUIC Datagram (RFC 9221) | ✅ | 新規接続時の動的ヘルスチェック。TCP 遮断やパケットロス悪化時にシームレスに H3 へ切り替え。 |
| **`h1`** *(別名 `plain-h1`)* | IP 直指定 HTTP/1.1 全二重 + PSK-AEAD | `plain-udp` ネイティブ AEAD データグラム | ✅ (Flight 1 事前導出 0-RTT) | **ドメイン・証明書不要の IP 直指定実験モード**。TLS オーバーヘッドなしの内層ストリーム認証暗号化。外観は標準的な全二重 HTTP/1.1 に偽装。 |

---

## 2. コアアーキテクチャと暗号設計

### A. TLS 転送メインライン (`h2` / `h3` / `auto`)
- **ハンドシェイクと認証**: TLS 1.3 標準ハンドシェイク（厳格な SNI 検証 / Strict SNI に対応）。
- **Transcript V2 HMAC 署名**: リクエストヘッダーに事前共有鍵（PSK）と長さプレフィックスによるドメイン分離（Domain Separation）を適用した HMAC-SHA256 署名を付与し、Method、Path、Target、Timestamp、Nonce を相互バインド。
- **2ms Group-Commit によるリプレイ攻撃防御**: サーバー側の永続化 Nonce キャッシュは、マイクロバッチ非同期ディスクフラッシュと条件変数（CondVar）起床メカニズムを採用。クラッシュ整合性を保証しつつ、高並行時のディスク I/O ボトルネックを排除。
- **ネイティブ UDP バイパス**: UDP トラフィックは独立した HTTP/3 Extended CONNECT および QUIC Datagram を通じて転送され、2048 ビットのスライディングビットマップによりパケットの順序逆転やリプレイを防御。
- **RFC 7540 HTTP/2 動的フレームパディング注入 (Dynamic Frame Padding)**: `h2` および `auto` モードにおいて、クライアントは HTTP/2 の HEADERS および DATA フレームに 8〜64 バイトのランダム長を持つ RFC 7540 規格準拠のパディングを動的注入。HTTP/2 フロー制御（Flow Control）と厳格に同期し、未消費のクォータはコネクションおよびストリームウィンドウへ自動返却。内層の平文長と外層の TLS レコード長の 1:1 相関関係を完全に破壊し、パケット長解析（パッシブフィンガープリンティング）を無効化。
- **厳格な証明書検証と偽造防止**: Xray クライアントはデフォルトでサーバーの TLS 証明書および公開鍵チェーンの検証を強制し、非 PSK 偽サーバーによるなりすましを排除。自己署名証明書環境向けに明示的な `allow_insecure` 設定を提供。Protobuf 定義を完全更新し、`server_id`、`replay_file`、`allow_insecure` のクロスノードデシリアライズ損失をゼロに抑制。
- **SO_REUSEPORT によるマルチコア並列リッスン (Linux Multi-Core Scaling)**: Linux 本番環境ではサーバーが自動的に `SO_REUSEPORT` を有効化し、CPU コア数に応じた独立したマルチワーカーリスナーをバインド。Linux カーネルのネットワークスタック層で直接コネクションの負荷分散を行い、高並行環境における Accept-Mutex のロック競合ボトルネックを排除。
- **Wire-Version 双方向互換性**: サーバーは最新のネイティブストリームクライアントと、独自のフレーム識別子（`X-Framing: 1`）を持つレガシークライアントを自動認識し、スムーズな下位互換性を確保。

### B. 専用線向け超高速キャリア (`stream` / Chitanda RawStream)
- **多相的離散ハンドシェイクとプローブオラクル排除 (Polymorphic Discrete Handshake & Zero Probe Oracle)**:
  - 固定ハンドシェイクパケット長のシグネチャを完全に排除。ClientHello の長さを 49〜113 バイト、ServerHello の長さを 41〜105 バイトに離散化。
  - コアフレームヘッダー形式は `[1B padLen ^ mask] [8B masked ts] [24B nonce] [16B tag] [padLen padBytes]`。PSK から導出された動的マスクによりタイムスタンプとパディング長を暗号化し、平文ゼロ値（`0x00000000`）の漏洩を完全遮断。
  - サーバーは最初の 49 バイトを読み取り、固定時間（Constant-time）HMAC-SHA256 で完全性と鮮度を検証。1 バイトのアクティブプローブオラクルを排除。未認証トラフィックに対しては即座にコネクションを切断し、0 バイト（無応答）を返送。
- **適応型動的レコードサイジング (Dynamic Record Sizing)**:
  - **低レイテンシ・インタラクティブモード**: 接続確立直後やアイドル時（>100ms 送信なし）は、MTU に最適化されたサイズ（1,418 バイト単位）で自動フレーム分割。大フレームによるパケット分割やキューイング遅延を解消し、Web 閲覧や API コールにおける TTFB（Time to First Byte）を 50% 以上短縮。
  - **限界バルクスループットモード**: 継続的なバーストトラフィック（累積送信量 >128KB）を検出すると、フレームウィンドウを 32KB（MaxChunkLen）まで自動かつ滑らかに拡大。シングルスレッドでのスループットは最大 **31.7 Gbps (3,962.5 MB/s)** に達し、かつ究極のヒープメモリ割り当てゼロ（0 allocs/op）を維持。
- **0-RTT 動的難読化ファーストフライトと優雅なハーフクローズ (Half-Close)**:
  - 0-RTT OPEN ターゲットフレームに 32〜256 バイトの動的ランダムパディングを強制注入し、初期パケット長のフィンガープリントを平滑化。
  - サーバー側で 2 フェーズコミット（Two-Phase Commit）型の永続化 Nonce キャッシュを採用（ClientHello + 0-RTT フレームの復号成功後に初めてディスク永続化を実行）。リプレイ攻撃によるキャッシュ汚染や、再起動・ノード間をまたぐリプレイを阻止。
  - TCP 全二重通信およびハーフクローズ（Half-Close）の協調を厳格にサポート。大容量ファイルの片方向ストリーミング通信にも完全対応。
- **DPI・アクティブプローブ耐性**:
  - 未認証トラフィック（スキャナーによる `GET / HTTP/1.1` や不正プローブパケットなど）を検知した場合、**即座に接続を切断して 0 バイトを返却。HTTP/Web エラー応答などの指紋は一切返送しない**。

### C. IP 直指定・実験的キャリア (`h1` / `plain-udp`)
- **標準全二重 HTTP/1.1 キャリア (`h1`)**:
  - 外層には標準的な `POST <path> HTTP/1.1` および `Transfer-Encoding: chunked` のみを使用し、サーバー側で全二重ストリーミングを有効化。
  - 0-RTT OPEN ターゲットフレームは Flight 1 パケットに統合して送信され、ターゲットへの即時接続を確立。
  - チャンクストリームリーダーは最大 64KB の正規大ブロックデータ転送を完全サポート。パケット分断によるデータ切り捨てを防ぎ、未認証の過大なメモリ割り当て（OOM）を防止。
- **`plain-udp` ネイティブ AEAD データグラムと完全暗号化高エントロピーペイロード**:
  - **完全暗号化・平文フィンガープリントゼロ**: 外層パケットは `[24B Crypto Nonce] [AEAD Ciphertext + 16B Tag]` のみで構成。SessionID、単調増加シーケンス番号（Seq）、タイムスタンプ、データペイロードのすべてが XChaCha20-Poly1305 暗号文内にカプセル化。外層シャノンエントロピーは **7.996+ bits/byte**（理論上限 8.0 に極めて近い）に達し、シーケンス番号や平文ヘッダーの特徴を完全に排除。
  - **双方向個別鍵と反射攻撃防御**: `c2sKey` と `s2cKey` を個別に導出。Associated Data（AD）に転送方向（`DirClientToServer` / `DirServerToClient`）を強制バインドし、反射されたパケットの復号は即座に失敗。
  - **リプレイ防御とパケット順序逆転の許容**: サーバー側で 2048 ビットのスライディングビットマップを保持してリプレイを検知・防御。最大 120 秒のタイムスタンプドリフト保護をサポート。
  - **クライアント送信元検証と並行安全性**: クライアントは対向 IP/Port が正規サーバーアドレスであることを厳格に検証。内部で独立したメモリプールを採用し、`net.PacketConn` のスレッドセーフな並行呼び出しを保証。
  - **サーバーリソース境界管理**: サーバー全体の最大アクティブセッション数（10,000）およびセッションあたりの最大転送ターゲット数（32）を制限し、悪意ある UDP フラッドによるファイルディスクリプタ（FD）やメモリの枯渇を防止。

### D. 多階層フォールバック機構 (Dynamic Masquerade Fallback)
パス不一致、メソッド検証失敗、または HMAC 認証に失敗した HTTP リクエストは、設定に応じて透過的にフォールバック:
1. **内蔵エンタープライズ ERP ゲートウェイ**: Vanguard Global Operations Hub (EBG v4.2) レスポンシブポータルおよび REST API を内蔵。
2. **ローカル静的ディレクトリ**: 指定された HTML/静的アセットをホスティング。
3. **Nginx UDS リバースプロキシ**: `unix:/path/to/nginx.sock` 経由でネットワークスタックのオーバーヘッドなしにローカル Web サービスへプロキシ。
4. **ローカルポートリバースプロキシ**: `127.0.0.1:8080` などのローカル HTTP サービスへ転送。

### E. ハーフクローズと接続ライフサイクル (Half-Close & Lifecycle)
- 正常な片方向 EOF は反対方向の通信を切断しません。250ms 強制ドレインは現在の仕様ではありません。
- `stream` は AEAD 認証付き空レコードで終了を通知します。裸の `[0x00, 0x00]` や未認証の transport EOF は正常終了として扱いません。
- H2/H3 の協商済みフレームでは HALF_CLOSE を使用します。両方向終了、I/O エラー、コンテキスト取消または双方向無通信で回収し、relay worker の終了を待ちます。
- SDK の `StreamServer.Close` は新規接納を止め、待機中の握手を中断し、接納済み handler を待ちます。特定の検証結果を全環境の FD リーク・DNS 障害解消保証にはしません。

### F. クライアントの Zero-DefaultResolver 規約と Mihomo ネイティブ名前解決連携
- **クライアントの防護的クラッシュ (`os.Exit(2)`) の根絶**: Mihomo (Clash.Meta) コアでは、プロキシのアウトバウンドが Go 標準ライブラリのシステム DNS リゾルバを直接呼び出すことを固く禁止しており（違反時は即座に `os.Exit(2)` でプロセス終了）、Chitanda クライアント SDK は Zero-DefaultResolver 規約を徹底。パケットの逆引き・解析はすべて `netip.ParseAddrPort` および `net.ParseIP` によるロックフリーなインメモリ処理で実行。
- **Mihomo ネイティブ名前解決とポリシールーティングの協調**: ノードのドメイン解決は Mihomo の `ProxyServerHostResolver` に完全委譲。UDP トンネル確立時には `c.dialer.ListenPacket` にリモート宛先 `AddrPort` を明示的に注入し、Linux ルーター環境における `fwmark` ルーティングポリシーと NIC バインドが 100% 正確にヒットすることを保証。

### G. Shadowsocks スタイルの双方向アクティビティ連動アイドルタイムアウト (Shadowsocks-Style Activity Idle Timeout)
- **大規模言語モデル（LLM / Codex / ChatGPT SSE）の長時間ストリーミングに完全対応**: 数 MB に及ぶ巨大プロンプト（Context）送信完了後、推論・思考・逐次トークン出力（SSE）が数分間に及ぶシナリオにおいて、従来のクライアント送信完了（`uploadDone`）後 60 秒での一律強制切断を完全撤廃。
- **双方向アクティビティ監視（`activityReader`）と動的自律更新**: 上り（クライアント $\to$ ターゲット）または下り（ターゲット $\to$ クライアント）のいずれかの方向で 1 バイトでもパケットが流れている限り、アイドルタイマー（`DefaultIdleTimeout = 300s`）を動的に自動リセット。
- **5大トランスポートモード全対応**: `stream`、`h2`、`h3`、`auto`、`h1`（`plain-h1`）の全キャリアで完全に対称実装。両方向が 300 秒間完全に無通信（完全な静黙）となった場合のみ安全にタイムアウト切断。
- **片方向終了後の通信**: 逆方向が生きている間は中継を継続します。接続取消・I/O エラー・双方向無通信などの終了条件は引き続き適用されます。

---

## 3. Go SDK 利用例

```go
package main

import (
	"context"
	"log"
	"net"
	"time"

	"github.com/violetaini/chitanda/pkg/client"
)

func main() {
	// デフォルト推奨: h2 (TLS 1.3 多重化メインライン)
	cli, err := client.New(client.Config{
		Server:       "server.example.com:443",
		ServerName:   "server.example.com",
		PSK:          []byte("your-32-byte-secure-pre-shared-key-here"),
		Path:         "/api/v1/sync",
		TCPTransport: client.TCPTransportH2, // モード: "h2", "stream", "h3", "auto", "h1"
	})
	if err != nil {
		log.Fatalf("Init client failed: %v", err)
	}
	defer cli.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. TCP アウトバウンドダイヤル (標準 net.Conn を返却)
	tcpConn, err := cli.DialContext(ctx, "tcp", "www.google.com:443")
	if err != nil {
		log.Fatalf("Dial TCP failed: %v", err)
	}
	defer tcpConn.Close()

	// 2. ネイティブ UDP アウトバウンドリスナー (標準 net.PacketConn を返却)
	udpConn, err := cli.ListenPacket(ctx)
	if err != nil {
		log.Fatalf("Listen UDP failed: %v", err)
	}
	defer udpConn.Close()

	dnsServer, _ := net.ResolveUDPAddr("udp", "1.1.1.1:53")
	dnsQuery := []byte{ /* ... DNS Wire Query ... */ }
	_, _ = udpConn.WriteTo(dnsQuery, dnsServer)
}
```

---

## 4. クライアント・サーバー設定例 (Mihomo & Xray-core)

詳細なパラメーターリファレンスと本番アーキテクチャについては **[docs/CONFIGURATION.md](docs/CONFIGURATION.md)** を参照してください。

### A. Mihomo (Clash.Meta) クライアント 5 モード設定例

Mihomo の `config.yaml` 内の `proxies` リストに直接指定します：

```yaml
proxies:
  # モード 1: H2 多重化モード (TLS 1.3 + HTTP/2 ストリーム多重化) - 公開ネットワーク推奨
  - name: "Chitanda-H2-Tokyo"
    type: chitanda
    server: jp.example.com
    port: 443
    psk: "your-32-byte-secure-pre-shared-key-here"
    path: "/api/v1/sync"
    transport: "h2"
    sni: "jp.example.com"
    pool-size: 4
    auto-scale: true
    max-pool-size: 8
    udp: true

  # モード 2: Stream 専用線高スループットモード (RawStream TCP + AES-128-GCM + PlainUDP Wire v3/VAES) - 専用線推奨
  - name: "Chitanda-Stream-Tokyo"
    type: chitanda
    server: 203.0.113.88
    port: 11323
    psk: "your-32-byte-secure-pre-shared-key-here"
    transport: "stream"
    server-id: "tokyo-node-01"
    # 以下はデフォルトで有効（上書きしたい場合のみ明示指定）:
    # fec-mode: "auto"           # auto | on | off
    # harq: true
    # calibrate: true
    # cipher: "aes-256-gcm"      # aes-256-gcm (VAES) | xchacha20-poly1305
    # quic-look: false           # オプトイン（有効時は look-name を併用）
    udp: true

  # モード 3: H3 ネイティブ QUIC モード (HTTP/3 0-RTT + デフォルト BBR + Head-of-Line ブロッキングなし)
  - name: "Chitanda-H3-Tokyo"
    type: chitanda
    server: jp.example.com
    port: 443
    psk: "your-32-byte-secure-pre-shared-key-here"
    path: "/api/v1/sync"
    transport: "h3"
    sni: "jp.example.com"
    # quic-cc: "bbr"             # bbr (デフォルト) | cubic
    udp: true

  # モード 4: Auto インテリジェント自己治癒モード (H2 主線 + 障害時 H3 へフォールバック)
  - name: "Chitanda-Auto-Tokyo"
    type: chitanda
    server: jp.example.com
    port: 443
    psk: "your-32-byte-secure-pre-shared-key-here"
    path: "/api/v1/sync"
    transport: "auto"
    sni: "jp.example.com"
    pool-size: 4
    udp: true

  # モード 5: H1 IP 直指定・証明書不要実験モード (全二重 HTTP/1.1 AEAD + Plain-UDP)
  - name: "Chitanda-H1-DirectIP"
    type: chitanda
    server: 203.0.113.88
    port: 18200
    psk: "your-32-byte-secure-pre-shared-key-here"
    path: "/gateway/stream/v2"
    transport: "h1"
    udp: true
```

完全な設定テンプレートは **[examples/mihomo/config.yaml](examples/mihomo/config.yaml)** を参照してください。

---

### B. Xray-core サーバー・クライアント 5 モード設定例

#### 1) サーバー側インバウンド設定 (`inbounds`)
```json
{
  "inbounds": [
    {
      "tag": "chitanda-h2-in",
      "port": 443,
      "protocol": "chitanda",
      "settings": {
        "psk": "your-32-byte-secure-pre-shared-key-here",
        "path": "/api/v1/sync",
        "transport": "h2",
        "strict_sni": "jp.example.com",
        "fallback": "127.0.0.1:8080"
      },
      "streamSettings": {
        "security": "tls",
        "tlsSettings": {
          "certificates": [{ "certificateFile": "/etc/ssl/cert.pem", "keyFile": "/etc/ssl/key.pem" }]
        }
      }
    },
    {
      "tag": "chitanda-stream-in",
      "port": 11323,
      "protocol": "chitanda",
      "settings": {
        "psk": "your-32-byte-secure-pre-shared-key-here",
        "server_id": "tokyo-node-01",
        "transport": "stream"
      },
      "streamSettings": { "security": "none" }
    },
    {
      "tag": "chitanda-h1-in",
      "port": 18200,
      "protocol": "chitanda",
      "settings": {
        "psk": "your-32-byte-secure-pre-shared-key-here",
        "path": "/gateway/stream/v2",
        "transport": "h1",
        "fallback": "127.0.0.1:80"
      },
      "streamSettings": { "security": "none" }
    }
  ]
}
```

#### 2) クライアント側アウトバウンド設定 (`outbounds`)
```json
{
  "outbounds": [
    {
      "tag": "chitanda-h2-out",
      "protocol": "chitanda",
      "settings": {
        "server": "jp.example.com:443",
        "server_name": "jp.example.com",
        "psk": "your-32-byte-secure-pre-shared-key-here",
        "path": "/api/v1/sync",
        "transport": "h2",
        "pool_size": 4,
        "auto_scale": true,
        "max_pool_size": 8,
        "allow_insecure": false
      }
    },
    {
      "tag": "chitanda-stream-out",
      "protocol": "chitanda",
      "settings": {
        "server": "203.0.113.88:11323",
        "psk": "your-32-byte-secure-pre-shared-key-here",
        "server_id": "tokyo-node-01",
        "transport": "stream"
      }
    },
    {
      "tag": "chitanda-h3-out",
      "protocol": "chitanda",
      "settings": {
        "server": "jp.example.com:443",
        "server_name": "jp.example.com",
        "psk": "your-32-byte-secure-pre-shared-key-here",
        "path": "/api/v1/sync",
        "transport": "h3",
        "allow_insecure": false
      }
    },
    {
      "tag": "chitanda-auto-out",
      "protocol": "chitanda",
      "settings": {
        "server": "jp.example.com:443",
        "server_name": "jp.example.com",
        "psk": "your-32-byte-secure-pre-shared-key-here",
        "path": "/api/v1/sync",
        "transport": "auto",
        "pool_size": 4,
        "allow_insecure": false
      }
    },
    {
      "tag": "chitanda-h1-out",
      "protocol": "chitanda",
      "settings": {
        "server": "203.0.113.88:18200",
        "psk": "your-32-byte-secure-pre-shared-key-here",
        "path": "/gateway/stream/v2",
        "transport": "h1"
      }
    }
  ]
}
```

完全なサーバーおよびクライアントの JSON ファイルは **[examples/xray/server_all_modes.json](examples/xray/server_all_modes.json)** および **[examples/xray/client_all_modes.json](examples/xray/client_all_modes.json)** を参照してください。

---

### C. 软路由与透明网关多通道连接池调优指南 (Soft Router Gateway Tuning)

Chitanda 在客户端（Mihomo / Xray）原生支持多物理载波连接池。在家庭、办公室或机房等**软路由 / 透明网关（TPROXY / TUN）**环境下，针对多设备、高并发场景，推荐按照以下指导进行连接池参数规划：

#### 1) 通道参数定义与运作原则
- **`pool-size` (TCP 物理通道数)**：控制客户端与服务端之间维护的独立 TLS 1.3 / H2 物理长连接数量（默认 `4`）。用于分散内网大量设备的 TCP 逻辑流，避免单一物理连接丢包引发队头阻塞。
- **`udp-pool-size` (UDP 物理通道数)**：控制客户端与服务端之间独立的 H3 / QUIC 物理通道数量（默认与 `pool-size` 相同，即 `4`）。不同 UDP 逻辑会话（游戏、DNS、语音）会自动按最小活跃流负载均衡分配至不同管道，实现 QoS 物理硬隔离。
- **动态扩容**：Mihomo 的 `h2`/`h3`/`auto` 节点默认启用（默认上限 `8`），可设置 `auto-scale: false` 关闭；`stream`/`h1` 不适用。Xray 出站需在 `settings` 中显式使用 `auto_scale: true`、`max_pool_size: 8`。`max-pool-size` 是每类载体池的上限，不保证实际吞吐提升。
- **开箱即用零配置**：日常个人设备使用时，**完全无需在配置中指定 `pool-size` 或 `udp-pool-size`**，内核默认自动建立 `4 TCP + 4 UDP` 独立通道池。

#### 2) 软路由硬件与通道推荐配置档位

| 软路由硬件类型 | 典型网络环境 | 推荐 `pool-size` (TCP) | 推荐 `udp-pool-size` (UDP) | 内存与性能评价 |
| :--- | :--- | :---: | :---: | :--- |
| **主流 x86 软路由**<br>(N100, N5105, J4125 等，内存 $\ge 4\text{GB}$) | 千兆家庭宽带，内网 10~50 台设备并发 | **6 ~ 8** | **4** | **黄金平衡档**。充分利用 4 核 CPU，内网多设备高并发抗挤压，内存开销微乎其微（~60MB 峰值）。 |
| **轻量 ARM / 低配盒子**<br>(MT7981, RK3568, 内存 512MB~1GB) | 普通家庭 5~10 台设备 | **4** | **2 ~ 4** | **保持默认 4 最安全**。防止极端突发流量下大量 UDP 环形缓冲区吃满内存触发 OOM。 |
| **高性能企业级网关**<br>(Core i5/i7/Xeon，多网卡 2.5G/10G 专线) | 2.5G/5G+ 专线，数百台设备并发 | **8 ~ 12** | **6 ~ 8** | 充分释放万兆网络并行吞吐，彻底消除大吞吐对竞技游戏的排队挤压。 |

> [!WARNING]
> **切忌盲目将通道数拉满（如 16+）**：
> 1. **避免 Bufferbloat 延迟暴增**：物理公网带宽是有限的。若同时开启过多物理长连接并发下发，多条连接的拥塞窗口会在光猫和运营商队列中互相争抢，引发缓冲区膨胀，导致所有设备 Ping 值从 40ms 暴增至 500ms+；
> 2. **避免特征暴露**：单客户端向境外单 IP 维持数十条活跃长连接属于极度突兀的异常机器行为，极易招致运营商 QoS 针对性干扰。

#### 3) Mihomo 软路由网关专用配置示例 (`config.yaml`)
```yaml
proxies:
  - name: "Chitanda-SoftRouter-Gateway"
    type: chitanda
    server: jp.example.com
    port: 443
    psk: "your-32-byte-secure-pre-shared-key-here"
    path: "/api/v1/sync"
    transport: "h2"
    sni: "jp.example.com"
    pool-size: 8          # 针对网关海量终端的高并发 TCP 流量（8 条 H2 管道）
    udp-pool-size: 4      # 针对网关独立游戏/DNS/语音等 QoS 隔离（4 条 H3 独立管道）
    udp: true
```

---

## 5. アップストリーム追従・自動 CI/CD パイプライン (Automated Upstream CI/CD)

本リポジトリの GitHub Actions ワークフロー (`.github/workflows/upstream-sync-build.yml`) により、以下の処理が完全自動化されています：
1. **自動監視**: `XTLS/Xray-core` および `MetaCubeX/mihomo` の最新リリースタグを毎日定期ポーリング。
2. **動的インジェクション**: `scripts/inject-xray.py` および `scripts/inject-mihomo.py` を実行し、非侵襲的にアダプターをマウント。
3. **マルチプラットフォーム自動リリース**: Windows / Linux / macOS の各 CPU アーキテクチャ向けバイナリを自動クロスコンパイルし、本リポジトリの [GitHub Releases](https://github.com/chitanda-project/chitanda/releases) に直接発行。

---

## 6. 3X-UI カスタム版ワンクリックデプロイ (3X-UI v2.3.11 with Chitanda Core v26.12.22 & Tsubasa)

本プロジェクトの専用ブランチ [`3x-ui`](https://github.com/chitanda-project/chitanda/tree/3x-ui) では、カスタマイズ版の **3X-UI (v2.3.11)** コントロールパネルを提供しています。実績のある堅牢な v2.3.11 アーキテクチャをベースに、カーネルのダウンロード元および更新インターフェースをシームレスに Chitanda Xray-core へリダイレクトしています。

### ワンクリックインストールコマンド

Linux サーバー（Ubuntu / Debian / CentOS / AlmaLinux 等）にて root 権限で実行します：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/chitanda-project/chitanda/3x-ui/install.sh)
```

### 主な機能と特徴
- **即時利用可能**: 3X-UI パネルのインストールから、最新の `xray-chitanda` カーネルの配備までを自動完了。
- **全トランスポートモード対応**: インバウンド設定にて `h2`、`stream`、`h3`、`auto`、`h1` をネイティブ選択可能。証明書不要の `stream` モード選択時は TLS 証明書および SNI フォームを自動非表示化。`server_id` ノード識別バインドに対応し、デフォルトでは `replay_file` を省略して Linux `tmpfs` 共有リプレイキャッシュ（`/run/chitanda-replay`）を自動使用（旧 `/etc/x-ui/replay_[ポート].db` は設定生成時に自動移行）。
- **全モード UDP ネイティブ対応**: Xray 原生 Plain-UDP Inbound とアンチリプレイウィンドウを搭載。単一ポートで TCP/UDP 同時待ち受けをサポートし、DNS クエリや UDP ゲーム通信の完全なプロキシに対応。
- **大容量・長ストリーム安定性**: 8 KiB 超過時の書き込みバッファ溢れ（`ErrBufferFull`）を根絶。適応型動的分割（1380 B $\to$ 8 KiB $\to$ 32 KiB）がフル稼働し、単一コア最大 2,000 MB/s 超のスループットと長文 AI ストリーミングの継続性を保証。
- **QR コード表示と一括エクスポート**: インバウンド管理メニューから Chitanda ノードの QR コード確認や一括エクスポート・共有が可能。
- **Web UI 上でのカーネルオンライン更新**: 3X-UI 管理画面の **Xray 設定 → バージョン切り替え** 機能が本リポジトリの GitHub Releases に連携済み。最新の Chitanda Xray カーネルをオンラインで直接選択・ホットアップデート可能。
- **接続ライフサイクル**: 正常なハーフクローズを保持し、取消・エラー時に中継 worker とリソースを回収します。ルーターのハングには他の原因もあり、ログとリソース測定で個別に確認してください（[仕様](docs/CONFIGURATION.md#6-高頻度ショートコネクションとモバイルゲーム向け最適化仕様-half-close--ブルーアーカイブ事例)）。
- **マルチアーキテクチャ対応**: Linux AMD64 (`x86_64`) および ARM64 (`aarch64`) を自動識別・適合。

### 3X-UI Xray カーネルの更新手順 (Updating 3X-UI Xray Kernel)

- **方式 1：Web 面板一键无缝切换（推荐）**
  1. 登录 3X-UI 面板网页后台；
  2. 进入 **面板设置 (Settings) $\rightarrow$ Xray 设置 / 版本控制**；
  3. 版本下拉框已内置对接本仓库，选择最新版本（如 **`v26.12.22`**）点击 **切换版本**，面板全自动下载、解压、覆盖并热重启。

- **方式 2：终端一键更新指令（不用进网页）**
  如果在终端操作，不能只执行 `rm`，而是需要一条龙“下载最新 Release $\rightarrow$ 解压覆盖 $\rightarrow$ 重启”：

  ```bash
  curl -fsSL https://github.com/chitanda-project/chitanda/releases/download/v26.12.22/Xray-linux-64.zip -o /usr/local/x-ui/bin/Xray.zip && \
  python3 -c "import zipfile, os; zipfile.ZipFile('/usr/local/x-ui/bin/Xray.zip').extract('xray', '/usr/local/x-ui/bin'); os.chmod('/usr/local/x-ui/bin/xray', 0o755); os.replace('/usr/local/x-ui/bin/xray', '/usr/local/x-ui/bin/xray-linux-amd64'); os.remove('/usr/local/x-ui/bin/Xray.zip')" && \
  x-ui restart
  ```

  > **注意**：`x-ui restart` 仅为重启面板服务，**不包含**缺失内核自动下载功能。若直接 `rm -f /usr/local/x-ui/bin/xray-linux-amd64` 后重启，面板会因为找不到二进制文件而提示 `未知版本 + error 运行状态`。请务必使用上述一键更新指令。

---

## 7. モバイルおよびルーターエコシステム統合 (OpenWrt & Android Ecosystem)

Chitanda ノードを各種端末でスムーズに利用できるよう、OpenWrt ソフトウェアルーターおよび Android 端末向けの専用クライアントと自動同期パイプラインを提供しています：

### A. OpenClash ルーター向けカスタム版 (`chitanda-openclash`)
- **リポジトリ**: [`violetaini/chitanda-openclash`](https://github.com/violetaini/chitanda-openclash)
- **カーネル自動リダイレクト**: OpenClash 公式のカーネルダウンロード・オンライン更新パスを Chitanda 専用 `mihomo` リリースへリダイレクト。
- **アクセラレーションミラーと自動リトライ**: `github_address_mod` プロキシロジックを強化し、ネットワーク状況に応じたフェイルオーバーを実装。ルーター上でのワンクリックカーネル更新を安定化。
- **クラッシュ防止と Zero-DefaultResolver 規約**: 高頻度 UDP 通信やドメイン指定ノード利用時に Mihomo の防護的アサーションクラッシュが発生する問題を排除し、OpenClash の 24 時間 365 日の安定稼働を実現。
- **上流自動同期パイプライン**: GitHub Actions により `vernesong/OpenClash` メインラインを定期追従し、最新の LuCI パッケージを自動ビルド・更新。

### B. Clash Meta For Android カスタム版 (`chitanda-cmfa`)
- **リポジトリ**: [`violetaini/chitanda-cmfa`](https://github.com/violetaini/chitanda-cmfa)
- **Chitanda プロトコルネイティブ統合**: Chitanda 拡張コアを組み込んだ `mihomo` モバイルコアをプリインストール。`h2`、`stream`、`h3`、`auto`、`h1` 全モードのノードインポート、スピードテスト、ルーティングに対応。
- **タグ追従・自動ビルド**: `MetaCubeX/ClashMetaForAndroid` 公式リリースタグを監視し、署名鍵およびコードを自動注入した上で最新 APK パッケージをビルド・リリース。

---

## 8. ビルドと検証 (Build & Verification)

```sh
# 全ユニットテストの実行（暗号化、反射攻撃防止、リプレイ攻撃注入、全二重ループバック、UDP シミュレーションを含む）
go test -count=1 -v ./...

# RawStream ゼロコピー・スループット・マイクロベンチマークの実行
go test -bench="." -benchmem github.com/violetaini/chitanda/internal/rawstream

# Linux 本番用バイナリのクロスコンパイル
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o bin/chitanda-server ./cmd/chitanda-server
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o bin/chitanda-client ./cmd/chitanda-client
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o bin/bench-direct ./cmd/bench-direct
```

---

## 9. パフォーマンスベンチマーク (Micro-Benchmarks)

x86_64 (AES-NI ハードウェアアクセラレーション有効) 環境における RawStream および AEADStream の実測ベンチマーク結果：

| ベンチマーク項目 | スループット | 1 回あたりの所要時間 | ヒープ割り当てメモリ | 1 回あたりの割り当て回数 |
| :--- | :---: | :---: | :---: | :---: |
| **`BenchmarkStreamConn_DynamicRecord_BulkThroughput`** | **3,962.50 MB/s (31.7 Gbps)** | 8.2 μs | **0 B/op** | **0 allocs/op** |
| **`BenchmarkStreamConn_Throughput`** | **1,984.90 MB/s (15.8 Gbps)** | 16.5 μs | **0 B/op** | **0 allocs/op** |
| **`BenchmarkAEADStream_Direct`** | **2,194.64 MB/s** | 7.4 μs | **0 B/op** | **0 allocs/op** |
| **`BenchmarkAES128GCM_Direct`** | **2,279.36 MB/s** | 7.1 μs | **0 B/op** | **0 allocs/op** |

*注：全二重ストリーミング転送、動的適応型レコードサイジング（Dynamic Record Sizing）、およびバッチディスクフラッシュにより、完全なヒープ割り当てゼロ（0 allocs/op）を実現。単一接続におけるバルクスループットは最大 31.7 Gbps に達し、ハードウェアバスおよび CPU の AES-NI 命令スループットの物理的限界に迫ります。*

---

## 10. 技術的境界とセキュリティに関する考慮事項 (Threat Model & Limitations)

1. **トランスポートキャリアの適用領域とネットワーク環境**:
   - `h2` / `h3`: TLS 1.3 暗号化および正規 SNI への偽装に依存しており、パブリックインターネットにおける**主力のセキュア通信キャリア**として位置付けられます。
   - `stream` (Chitanda RawStream): HTTP プロトコルの冗長性を完全に排除し、AES-128-GCM + 動的パディングを採用。**IEPL / IPLC 専用線および BGP 中継ネットワーク** に特化して設計されており、超高スループットを実現するとともに、商用 DPI やファイアウォールによるアクティブプローブ（HTTP 嗅探）を遮断します。
   - `h1`: 証明書不要のダイレクト接続および HTTP 偽装能力を備え、IP 直指定やイントラネット貫通トンネルとして機能します。
2. **前方秘匿性（Forward Secrecy）に関する注意事項**:
   - TLS モード (`h2` / `h3`): 完全な ECDHE ハンドシェイク後の通信は前方秘匿性（PFS）を持ちます。TLS 0-RTT early data には同等の PFS を仮定できません。
   - 静的 PSK モード (`stream` / `h1` / `plain-udp`): 事前共有鍵（PSK）からセッション鍵を導出するため、エフェメラル鍵交換による PFS は備えていません。機密性の高いパブリックインターネット通信には TLS 1.3 キャリアの使用を推奨します。
3. **0-RTT およびリプレイ攻撃防御**:
   - `stream`: サーバー側で 2 フェーズコミット（Two-Phase Commit）型の永続化リプレイキャッシュを採用し、認証および復号に成功した Nonce のみをディスクへ書き込みます。また、ServerID とバインドすることでノード間をまたぐリプレイ攻撃を防御します。
   - `plain-udp`: XChaCha20-Poly1305（24 バイト Nonce）、双方向で独立した導出鍵（`c2sKey` / `s2cKey`）、および方向識別 AD を採用し、方向反射を抑止します。ランダム Nonce の衝突確率は小さくなりますがゼロではありません。再起動時の防御と ServerID の設定条件は上記のアップグレード注意および修復記録を参照してください。

---

## 11. 免責事項および利用規約 (Disclaimer & Terms of Use)

本ソフトウェア（Chitanda およびその関連ツール・コンポーネントを含みます。以下「本ソフトウェア」）をダウンロード、複製、改変、インストール、実行、または利用するすべての利用者（以下「ユーザー」）は、以下の条項を注意深く読み、全面的に同意したものとみなされます。**以下の条項に同意できない場合、または遵守できない場合は、本ソフトウェアを直ちに削除し、一切の利用を中止してください。**

### 1. 学術研究および技術検証目的の限定
本ソフトウェアは、暗号化プロトコルの動作検証、ネットワーク転送効率の研究、高並行通信アーキテクチャの性能評価、および個人的な学術探求のみを目的として公開されています。悪意あるネットワーク攻撃、不正アクセス、検閲回避を目的とした不正な手段の提供、あるいは違法な目的での利用を意図・推奨するものではありません。

### 2. 商用利用の厳格な禁止 (Strict Prohibition of Commercial Use)
本ソフトウェアおよびその派生物は、**非営利かつ個人的な研究・実験目的でのみ利用可能です。**
商用目的での利用（以下を含みますがこれらに限定されません）は固く禁止されています：
- 本ソフトウェアをコア技術として組み込んだ商用 VPN サービス、有償プロキシサービス、ネットワークアクセラレーションサービスの構築・運営・販売。
- 本ソフトウェアまたはカスタマイズ版の有償販売、ライセンス販売、再頒布、またはこれらを通じた直接的・間接的な収益化行為。
- クラウド事業者やホスティングサービス上での有償ノード・回線提供における転用。

### 3. 利用者の居住国・地域における適用法令の遵守 (Compliance with Applicable Laws)
1. **法令遵守義務**: ユーザーは、本ソフトウェアの利用にあたり、自身が居住または滞在する国・地域、およびサーバーや中継ノードが物理的または法的に所在する国・地域のすべての法令、条例、通信規制（電気通信事業法、不正アクセス禁止法、通信の秘密保護法、暗号輸出入管理規制、およびサイバーセキュリティ関連法規を含みますがこれらに限定されません）を自らの責任において完全に遵守しなければなりません。
2. **利用制限および禁止**: **ユーザーが居住または所在する国・地域の法令により、暗号化通信ツールの配備、特定のプロキシプロトコルの利用、またはネットワークトラフィックの迂回・制御が制限または禁止されている場合、ユーザーは本ソフトウェアをダウンロード、インストール、構成、または使用することは一切認められません（直ちに使用を中止してください）。**
3. **違法行為の禁止**: 本ソフトウェアを、不正アクセス、マルウェア配布、DoS/DDoS 攻撃、著作権侵害、詐欺、その他法令または公序良俗に反する行為のために利用することを厳格に禁止します。

### 4. 無保証および責任の制限 (Disclaimer of Warranty & Limitation of Liability)
1. **現状有姿での提供 (AS IS)**: 本ソフトウェアは「現状有姿」（AS IS）かつ「提供可能な限度」で提供され、商品性、特定目的への適合性、権利の非侵害性、動作の完全性、セキュリティ、エラーや脆弱性の不存在を含め、明示的または黙示的を問わず、いかなる種類の保証も行われません。
2. **責任の否認**: 本ソフトウェアの開発者、メンテナー、および貢献者は、本ソフトウェアの利用、誤用、または利用不能から生じたいかなる損害（直接損害、間接損害、特別損害、付随的損害、派生的損害、逸失利益、データ損失、通信機器の障害、行政処分、刑事罰、法的紛争などを含むがこれらに限定されない）に対しても、法的根拠（契約責任、不法行為責任、過失責任など）を問わず、一切の責任を負いません。
3. **自己責任の原則**: 本ソフトウェアの使用に関する一切のリスクは、ユーザー自身が単独で負担するものとします。

### 5. ソースコード利用許諾 (Source Code License)
本プロジェクトのソースコードは、**[PolyForm Noncommercial License 1.0.0](LICENSE)** に基づいて公開・提供されています。
個人による学術研究、非営利目的の実験、学習、および非営利組織での利用に限り、ソースコードの利用、複製、改変、および再頒布が許可されます。いかなる商用利用・営利サービス化も禁止されています。詳細なライセンス条文はリポジトリ直下の [LICENSE](LICENSE) を参照してください。

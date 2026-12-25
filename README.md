<div align="center">

<img src="https://raw.githubusercontent.com/chitanda-project/chitanda/main/public/avatar.webp" alt="Chitanda" width="120" />

# Chitanda（千反田）

Go で実装した TCP・UDP 転送プロトコルと組み込み用 SDK

[![Release](https://img.shields.io/github/v/release/chitanda-project/chitanda?color=blue&style=flat-square)](https://github.com/chitanda-project/chitanda/releases)
[![Build](https://github.com/chitanda-project/chitanda/actions/workflows/build-mihomo-stable.yml/badge.svg)](https://github.com/chitanda-project/chitanda/actions)
[![License](https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-green?style=flat-square)](LICENSE)
[![Official Website](https://img.shields.io/badge/Official-chitanda.net-blue?style=flat-square)](https://chitanda.net)

</div>

Chitanda は、自分で管理するサーバーを経由して TCP と UDP を転送するためのプロトコルです。クライアントには Chitanda 対応の Mihomo または Xray、サーバーには対応版 Xray または単体サーバーを使えます。Go アプリケーションからは `net.Conn` と `net.PacketConn` を通じて利用できます。

[配布ファイル](https://github.com/chitanda-project/chitanda/releases) · [設定ガイド](docs/CONFIGURATION.md) · [モード別の仕様](TRANSPORT_MODES.md) · [設定例](examples/) · [ICMP Echo](docs/ICMP.md)

> [!WARNING]
> ### ⚠️ 免責事項 (Disclaimer)
> 本プロジェクトおよび関連リソースは、学術研究、ネットワークセキュリティ検証、および正当な管理運用を目的として公開・提供されています。
>
> 1. **法令遵守の義務**：本ソフトウェアおよび関連コードを利用する際は、**必ずご利用者ご自身の所在国・地域の法令および規則を遵守してください**。
> 2. **利用の禁止**：本ソフトウェアの利用が所在国または地域の法令・規則に違反する場合、**いかなる目的であっても本ソフトウェアのダウンロード、インストール、実行、および二次配布を行わないでください**。
> 3. **免責条項**：開発者およびプロジェクト保守管理者は、本ソフトウェアの使用、誤用、またはそれに関連して生じたいかなる損害、法的紛争、および責任についても一切の責任を負いません。

## モードの選び方

最初に **TCP の接続方法**と **UDP が通る経路**を確認してください。たとえば `h2` を選んでも、UDP 通信には HTTP/3 を使います。ウェブページが開けてもゲームや DNS がタイムアウトする場合は、サーバーまでの UDP の疎通を別に確認してください。

| `transport` | TCP の転送方式 | UDP の転送方式 | 選択の目安 |
|---|---|---|---|
| `h2`（既定） | TLS 1.3 上の HTTP/2 | HTTP/3 Datagram | 証明書を用意でき、複数の TCP 接続をまとめたい場合 |
| `h3` | HTTP/3 ストリーム | HTTP/3 Datagram | サーバーまでの UDP 経路が安定している場合 |
| `auto` | HTTP/2 を優先し、接続状況に応じて HTTP/3 に切り替え | HTTP/3 Datagram | 両方の経路を利用できる場合 |
| `stream` | RawStream（AES-128-GCM） | Plain-UDP | 専用線や中継回線で TCP と UDP を独立して運びたい場合 |
| `h1`（別名 `plain-h1`） | HTTP/1.1 と AEAD による全二重通信 | Plain-UDP | TLS 証明書を使わず、IP アドレスを直接指定して検証する場合 |

- **TLS を使うモード**では証明書の名前とクライアントの SNI を合わせます。`auto` でも UDP の転送先は HTTP/3 のままです。
- **`stream` と `h1`** では UDP を独立したソケットで送ります。Plain-UDP はペイロードを暗号化します。`cipher` を変更しても RawStream の TCP 暗号は変わりません。
- **ICMP Echo** は IPv4 と IPv6 の Echo Request / Reply に対応します。サーバーには raw ソケットを開く権限が必要です。利用条件は [ICMP ガイド](docs/ICMP.md) を参照してください。

## 最小構成で接続する

ここでは、Xray サーバーと Mihomo クライアントを `stream` で接続します。両端に [Chitanda 対応ビルド](https://github.com/chitanda-project/chitanda/releases) を用意し、サーバーで TCP と UDP の両方にポート `11323` を許可します。

1. `openssl rand -hex 32` などで事前共有鍵（PSK）を生成します。以下の `REPLACE_WITH_YOUR_OWN_RANDOM_PSK_32_BYTES_MIN` を両端で同じ文字列に置き換えます。PSK は 32 バイト以上必要です。
2. `203.0.113.88` を実際のサーバーアドレスに置き換えます。ポート番号とサーバー識別子も両端で合わせます。
3. 以下の設定を既存の `inbounds` と `proxies` に追加します。同じキーがすでにある場合は配列の要素だけを追加してください。

### サーバー側（Xray）

```json
{
  "inbounds": [
    {
      "tag": "chitanda-stream-in",
      "port": 11323,
      "protocol": "chitanda",
      "settings": {
        "transport": "stream",
        "server_id": "tokyo-node-01",
        "psk": "REPLACE_WITH_YOUR_OWN_RANDOM_PSK_32_BYTES_MIN"
      }
    }
  ]
}
```

### クライアント側（Mihomo / OpenClash）

```yaml
proxies:
  - name: Chitanda-Stream
    type: chitanda
    server: 203.0.113.88
    port: 11323
    transport: stream
    server-id: tokyo-node-01
    psk: "REPLACE_WITH_YOUR_OWN_RANDOM_PSK_32_BYTES_MIN"
    udp: true
```

設定を読み込んだら、利用するプロキシグループで `Chitanda-Stream` を選択し、TCP と UDP を個別に確認します。OpenClash では、設定ファイルの検証に実際の起動時と同じホームディレクトリと `SAFE_PATHS` を使ってください。

### 1 つのポートを複数のユーザーで共有する

Xray のインバウンドでは、上の `settings` 全体を次の例で置き換えます。`users` と直下の `psk` は併用できません。登録上限は 128 ユーザーです。

```json
{
  "transport": "stream",
  "server_id": "tokyo-node-01",
  "users": [
    { "email": "alice@example.com", "psk": "REPLACE_WITH_ALICE_RANDOM_PSK_32_BYTES_MIN", "level": 0 },
    { "email": "bob@example.com", "psk": "REPLACE_WITH_BOB_RANDOM_PSK_32_BYTES_MIN", "level": 0 }
  ]
}
```

各ユーザーに異なる PSK を生成し、クライアントには本人の PSK だけを設定します。`email` は統計用の識別子です。大文字と小文字だけが異なる名前は重複として扱われます。ユーザー別の通信量を取得するには、Xray の統計機能と対象レベルのポリシーも設定してください。

## 設定項目と適用範囲

以下は Chitanda 対応版の [Mihomo](integration/mihomo/chitanda.go) と [Xray](integration/xray_conf/chitanda.go) で設定を省略した場合の値です。Go SDK を直接使う場合は、必要なオプションを `client.Config` に指定してください。

| Mihomo（YAML） | Xray（JSON） | 既定値 | 適用範囲 |
|---|---|---|---|
| `quic-cc` | `quic_cc` | `bbr` | QUIC 接続ごとの輻輳制御。`cubic` も選択可能 |
| `fec-mode` | `fec_mode` | `auto` | Plain-UDP の前方誤り訂正。`auto`、`on`、`off` |
| `harq` | `harq` | `true` | FEC で復元できないときに追加の修復データを要求 |
| `calibrate` | `calibrate` | `true` | 送信可能なサイズと損失が集中するサイズ帯を測定 |
| `cipher` | `cipher` | `aes-256-gcm` | Plain-UDP の暗号方式。`xchacha20-poly1305` も選択可能 |
| `quic-look` | `quic_look` | `false` | Plain-UDP のオプション。対応するサーバーで使用 |

### Plain-UDP の損失回復と経路の測定

- **FEC** は `auto` の平常時には修復パケットを送りません。損失報告や経路測定の制御パケットは送信されます。損失を検出すると、後続のデータに対する冗長度を調整します。
- **HARQ** は不足分に応じて追加の修復データを要求します。要求はグループごとに最大 2 回、1 回につき最大 4 個です。送信側で保存期限や容量の上限を超えたデータは復元できない場合があります。
- **経路の測定**では、同じクライアント内で接続先の IP アドレスとポートごとに測定結果を 10 分間キャッシュします。経路の切り替え時には、切り替え先の測定結果を再利用するか、再測定します。
- **セッション同期**では、キャッシュを使う場合も `FrameSessionSync` で送信サイズの上限、避けるサイズ帯（DropWindow）、往復時間（RTT）をサーバーに通知します。サーバーはこれらを下りのパケット分割や補完要求の間隔に反映します。同期には確認応答と最大 2 回の再送があり、古い通知が遅れて届いても新しい設定を維持します。

### 接続プールとルーターの負荷

`h2`、`h3`、`auto` の接続プールの初期サイズは 4 です。変更する場合は Mihomo で `pool-size`、Xray で `pool_size` を指定します。同時接続数が多い場合は、CPU 使用率、メモリ使用量、応答時間を測りながら調整してください。接続数を増やしても単一の TCP フローが複数の回線に分割されるわけではありません。

`stream` の TCP 輻輳制御は OS が担当します。`quic-cc`、Plain-UDP の FEC、HARQ は RawStream の TCP には適用されません。GF(256) の演算には CPU に応じて SSSE3、AVX2、GFNI、NEON などを使い、利用できない場合は Go の実装を使います。AES-256-GCM も VAES が利用できない環境では標準ライブラリの実装を利用します。

## モード別の設定例

以下の例では、TLS 用にポート `443`、`stream` 用に `11323`、`h1` 用に `18200` を使います。TLS 用のインバウンドで HTTP/2 と HTTP/3 を受け付けるため、クライアントの 5 モードに対してサーバー側の設定は 3 件です。アドレス、証明書、PSK、フォールバック先は環境に合わせて変更してください。

<details>
<summary>Mihomo のプロキシ設定（5 モード）</summary>

```yaml
proxies:
  - name: "Chitanda-H2-Tokyo"
    type: chitanda
    server: jp.example.com
    port: 443
    psk: "REPLACE_WITH_YOUR_OWN_RANDOM_PSK_32_BYTES_MIN"
    path: "/api/v1/sync"
    transport: "h2"
    sni: "jp.example.com"
    pool-size: 4
    auto-scale: true
    max-pool-size: 8
    udp: true


  - name: "Chitanda-Stream-Tokyo"
    type: chitanda
    server: 203.0.113.88
    port: 11323
    psk: "REPLACE_WITH_YOUR_OWN_RANDOM_PSK_32_BYTES_MIN"
    transport: "stream"
    server-id: "tokyo-node-01"
    # 以下は既定値。変更する項目だけコメントを外してください。
    # fec-mode: "auto"           # auto | on | off
    # harq: true
    # calibrate: true
    # cipher: "aes-256-gcm"      # aes-256-gcm | xchacha20-poly1305
    # quic-look: false           # 必要に応じて look-name を指定
    udp: true


  - name: "Chitanda-H3-Tokyo"
    type: chitanda
    server: jp.example.com
    port: 443
    psk: "REPLACE_WITH_YOUR_OWN_RANDOM_PSK_32_BYTES_MIN"
    path: "/api/v1/sync"
    transport: "h3"
    sni: "jp.example.com"
    # quic-cc: "bbr"             # bbr (デフォルト) | cubic
    udp: true


  - name: "Chitanda-Auto-Tokyo"
    type: chitanda
    server: jp.example.com
    port: 443
    psk: "REPLACE_WITH_YOUR_OWN_RANDOM_PSK_32_BYTES_MIN"
    path: "/api/v1/sync"
    transport: "auto"
    sni: "jp.example.com"
    pool-size: 4
    udp: true


  - name: "Chitanda-H1-DirectIP"
    type: chitanda
    server: 203.0.113.88
    port: 18200
    psk: "REPLACE_WITH_YOUR_OWN_RANDOM_PSK_32_BYTES_MIN"
    path: "/gateway/stream/v2"
    transport: "h1"
    udp: true
```

[設定ファイルの例](examples/mihomo/config.yaml)

</details>

<details>
<summary>Xray のインバウンドとアウトバウンド</summary>

### Xray のサーバー設定

```json
{
  "inbounds": [
    {
      "tag": "chitanda-h2-in",
      "port": 443,
      "protocol": "chitanda",
      "settings": {
        "psk": "REPLACE_WITH_YOUR_OWN_RANDOM_PSK_32_BYTES_MIN",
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
        "psk": "REPLACE_WITH_YOUR_OWN_RANDOM_PSK_32_BYTES_MIN",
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
        "psk": "REPLACE_WITH_YOUR_OWN_RANDOM_PSK_32_BYTES_MIN",
        "path": "/gateway/stream/v2",
        "transport": "h1",
        "fallback": "127.0.0.1:80"
      },
      "streamSettings": { "security": "none" }
    }
  ]
}
```

### Xray のクライアント設定（5 モード）

```json
{
  "outbounds": [
    {
      "tag": "chitanda-h2-out",
      "protocol": "chitanda",
      "settings": {
        "server": "jp.example.com:443",
        "server_name": "jp.example.com",
        "psk": "REPLACE_WITH_YOUR_OWN_RANDOM_PSK_32_BYTES_MIN",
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
        "psk": "REPLACE_WITH_YOUR_OWN_RANDOM_PSK_32_BYTES_MIN",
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
        "psk": "REPLACE_WITH_YOUR_OWN_RANDOM_PSK_32_BYTES_MIN",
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
        "psk": "REPLACE_WITH_YOUR_OWN_RANDOM_PSK_32_BYTES_MIN",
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
        "psk": "REPLACE_WITH_YOUR_OWN_RANDOM_PSK_32_BYTES_MIN",
        "path": "/gateway/stream/v2",
        "transport": "h1"
      }
    }
  ]
}
```

[サーバー用 JSON](examples/xray/server_all_modes.json) · [クライアント用 JSON](examples/xray/client_all_modes.json)

</details>

## 配布ファイルの選択と確認

[Releases](https://github.com/chitanda-project/chitanda/releases) には複数の製品が並びます。利用するコアと CPU アーキテクチャに合うファイルを選んでください。

| 利用環境 | 選ぶファイルと確認先 |
|---|---|
| Mihomo / OpenClash | 安定版の Mihomo。OpenClash で `linux-amd64-v1` を使う場合は `clash-linux-amd64-v1.tar.gz` |
| Mihomo の開発版 | [Prerelease-Alpha](https://github.com/chitanda-project/chitanda/releases/tag/Prerelease-Alpha) |
| Xray / 3X-UI | 対象 OS と CPU に合う Xray のアーカイブ。管理画面は [3x-ui ブランチ](https://github.com/chitanda-project/chitanda/tree/3x-ui) を参照 |
| Android / デスクトップ | [CMFA](https://github.com/chitanda-project/chitanda-cmfa) または [Verge](https://github.com/chitanda-project/chitanda-verge) のアプリ配布ページ |

同じバージョン番号でもビルドが異なる場合があります。対象のリリースから `build-info.json` を取得し、`chitandaCommit` でソースのコミットを確認します。`artifacts` 内の `sha256` は配布アーカイブ、`coreSha256` は展開後の実行ファイルに対応します。

[OpenClash](https://github.com/chitanda-project/chitanda-openclash) での確認例です。ファイルの配置先やプロセス名は環境に合わせてください。

```sh
# 保存されている実行ファイル
sha256sum /etc/openclash/core/clash_meta

# 実際に動作しているプロセス
for pid in $(pidof clash); do
  sha256sum "/proc/$pid/exe"
done
```

コアを差し替える前に、既存の実行ファイルと設定をバックアップしてください。サーバーを先に切り替え、クライアントを順に移行します。Wire v2 専用のサーバーに接続する必要がある場合は、暗号方式を含めて旧環境の設定と合わせてください。

### 3X-UI で管理する場合

Linux に導入する場合は、専用ブランチの [インストールスクリプト](https://github.com/chitanda-project/chitanda/blob/3x-ui/install.sh) を取得し、内容を確認してから管理者権限で実行してください。既存の環境では、データベースと設定をバックアップしてから、管理画面の Xray 設定でコアのバージョンを選択します。管理画面を再起動するだけでは、削除した実行ファイルは復元されません。

## 接続できないとき

| 症状 | 確認する項目 |
|---|---|
| `chitanda` が認識されない | 起動中のコアが Chitanda 対応版か、設定を読み込むプロセスと同じか |
| TCP は通るが UDP がタイムアウトする | クライアントの `udp`、サーバーの UDP 待ち受け、ファイアウォール、選択したモードの UDP 経路 |
| TLS の接続に失敗する | 証明書の有効期限とホスト名、SNI、両端の `path`、システム時刻 |
| `stream` で認証に失敗する | PSK と、Mihomo の `server-id` / Xray の `server_id` の一致 |
| 大きな UDP パケットだけ届かない | 経路の MTU、両端の Wire v3 対応、`calibrate` の設定 |
| 接続はできるがユーザー別の統計が空になる | インバウンドの `users`、各ユーザーの `email` と `level`、Xray の統計ポリシー |

## Go SDK

モジュールのインポートパスは [go.mod](go.mod) の `github.com/violetaini/chitanda` です。次の例は、環境変数 `CHITANDA_PSK` に接続先の PSK を設定した状態で使用します。

```go
package main

import (
	"context"
	"log"
	"os"
	"time"

	"github.com/violetaini/chitanda/pkg/client"
)

func main() {
	// PSK は環境変数から読み込みます。
	cli, err := client.New(client.Config{
		Server:       "jp.example.com:443",
		ServerName:   "jp.example.com",
		PSK:          []byte(os.Getenv("CHITANDA_PSK")),
		Path:         "/api/v1/sync",
		TCPTransport: client.TCPTransportH2,
	})
	if err != nil {
		log.Fatalf("クライアントの初期化に失敗しました: %v", err)
	}
	defer cli.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// TCP 接続を開きます。
	tcpConn, err := cli.DialContext(ctx, "tcp", "example.com:443")
	if err != nil {
		log.Printf("TCP 接続に失敗しました: %v", err)
		return
	}
	defer tcpConn.Close()

	// UDP 用のソケットを取得します。
	udpConn, err := cli.ListenPacket(ctx)
	if err != nil {
		log.Printf("UDP ソケットの取得に失敗しました: %v", err)
		return
	}
	defer udpConn.Close()
}
```

`DialContext` は `net.Conn`、`ListenPacket` は `net.PacketConn` を返します。アプリケーションでは接続先ごとにクライアントを再利用し、終了時に `Close` を呼び出してください。

## ビルドとテスト

Go のバージョンは [go.mod](go.mod) を参照してください。リポジトリのルートで次のコマンドを実行します。

```sh
go build -mod=readonly -tags=http2legacy ./cmd/chitanda-server ./cmd/chitanda-client ./cmd/chitanda-ping
go test -mod=readonly -tags=http2legacy ./internal/... ./pkg/... -count=1 -timeout=180s
go test -mod=readonly ./internal/rawstream -run '^$' -bench 'Benchmark(AEADStream_Direct|FramedWriter_DynamicSizing_Bulk)$' -benchmem
```

最後のコマンドは暗号処理とフレーム書き込みのマイクロベンチマークです。実回線の評価では、同じ端末と経路で TCP の単一接続と複数接続を分け、UDP ではパケットサイズ、送信レート、損失率、RTT を記録してください。

配布用コアには専用のアダプターと依存ライブラリのパッチを組み込みます。QUIC の接続単位の輻輳制御には、対応する quic-go が必要です。ビルド手順は [Mihomo 安定版](.github/workflows/build-mihomo-stable.yml)、[Mihomo 開発版](.github/workflows/build-mihomo-alpha.yml)、[Xray](.github/workflows/build-xray.yml) を参照してください。Xray には独立したプロトコルとして [Tsubasa](third_party/tsubasa/) も組み込まれます。

## 運用上の注意

- 証明書の検証を有効にし、PSK や秘密鍵をログや公開設定に含めないでください。
- 転送先のアクセス制御を確認し、管理画面や内部ネットワークへの意図しない接続を防いでください。
- 暗号化しても通信先の IP アドレス、パケット長、送信間隔などは観測されます。回線品質や通信の識別されにくさは利用環境によって異なります。

---

## 免責事項および利用規約 (Disclaimer & Terms of Use)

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

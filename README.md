# bgp-xdp

GoBGP で受けた **BGP FlowSpec (RFC 8955 / RFC 8956)** を、**eBPF/XDP** でパケット処理に反映するデーモンです。
XDP プログラムは [atoonk/xdp-tutorial の `xdp_prog_kern_03.c`](https://github.com/atoonk/xdp-tutorial/blob/master/packet-solutions/xdp_prog_kern_03.c) と同じ「最小限の自前ヘッダ + 単一の XDP プログラム」という構成をベースに、FlowSpec のマッチ条件・アクション・カウンタを扱えるように作り直したものです。ロード・マップ操作・アタッチはすべて **cilium/ebpf** で行います。

```
 ┌────────────┐   BGP UPDATE (SAFI=133)   ┌──────────────────────────┐
 │  Router /  │ ────────────────────────► │ bgpxdp                   │
 │  RR        │                           │  ┌────────────────────┐  │
 └────────────┘                           │  │ embedded GoBGP     │  │
                                          │  │  best-path watcher │  │
                                          │  └─────────┬──────────┘  │
                                          │            │ flowspec.Rule│
                                          │  ┌─────────▼──────────┐  │
                                          │  │ cilium/ebpf loader │  │
                                          │  └─────────┬──────────┘  │
                                          └────────────┼─────────────┘
                                                       │ maps update
 ┌─────────────┐        XDP (native/generic) ┌─────────▼──────────┐
 │ NIC / veth  │ ───────────────────────────► │ xdp_flowspec_prog  │
 └─────────────┘        pass / drop / police  └────────────────────┘
```

## 対応している FlowSpec

| コンポーネント | 対応 | 備考 |
|---|---|---|
| destination / source prefix (IPv4) | ✅ | LPM 相当のマスク比較 |
| destination / source prefix (IPv6) | ✅ | offset は未対応（該当ルートはスキップ） |
| protocol | ✅ | IPv6 は拡張ヘッダを辿った先の L4 プロトコル |
| port / destination-port / source-port | ✅ | 単一レンジのみ（`>=`/`<=`/`==` の AND まで） |
| ICMP type / code | ✅ | ICMP・ICMPv6 の両方 |
| TCP flags | ✅ | `=` / `!` のマスク一致 |
| fragment | ✅ | is / first / last / dont-fragment |
| DSCP | ✅ | 単一レンジ |
| packet-length | ❌ | 未対応。ログを出してルートをスキップ |
| label / MAC / VLAN / ether-type など L2 系 | ❌ | L2VPN FlowSpec は対象外 |

アクション（extended community）:

| アクション | 対応 |
|---|---|
| `discard`（traffic-rate 0） | ✅ XDP_DROP |
| `rate-limit <bytes/sec>` | ✅ トークンバケットで超過分を XDP_DROP |
| `accept` | ✅ XDP_PASS |
| `terminal` / `sample` | パースのみ（評価は常に first-match） |
| `redirect` / `mark` | ❌ 未対応。ルートをスキップ |

## 必要なもの

- Linux **5.17 以上**（XDP から `bpf_loop()` を利用）
- 実行時: root、または `CAP_BPF` + `CAP_NET_ADMIN`
- ビルド時: Go 1.22.7 以上
- XDP を再生成する場合のみ: clang（BPF ターゲット付き）、llvm-strip

生成済みの `internal/xdp/bpf/xdpflowspec_bpfel.{go,o}` を同梱しているので、**通常の `go build` に clang は不要**です。

## ビルド

```console
$ make build          # bin/bgpxdp
$ make check          # go vet + go test
$ make generate       # bpf/xdp_flowspec.c を変更したときだけ
```

## 使い方

### 1. 起動

```console
$ sudo ./bin/bgpxdp \
    --iface eth0 \
    --asn 65000 \
    --router-id 10.0.0.1 \
    --grpc-addr 127.0.0.1:50051 \
    --http-addr 127.0.0.1:9900 \
    --log-level info
```

`--iface` にアタッチし、`--bgp-listen-port`（既定 179）で BGP を待ち受けます。
`--xdp-mode` は `auto`（native → generic フォールバック）、`native`、`generic` から選べます。
BGP ピアを設定する場合:

```console
$ sudo ./bin/bgpxdp --iface eth0 --asn 65000 --router-id 10.0.0.1 \
    --peer 192.0.2.1:65001 --peer '[2001:db8::1]:65002'
```

IPv6 ピアは `'[2001:db8::1]:65002'` の形式です（シェルのクォートに注意）。

### 2. FlowSpec ルートの投入

同梱の GoBGP サーバは gRPC API (`--grpc-addr`) を公開しているので、`gobgp` CLI でそのまま投入できます。

```console
# 10.0.0.0/24 宛て TCP/80 を破棄
$ gobgp global rib add -a ipv4-flowspec \
    match destination 10.0.0.0/24 protocol tcp destination-port =80 \
    then discard

# 1000 bytes/sec にレート制限（超過分を drop）
$ gobgp global rib add -a ipv4-flowspec \
    match destination 203.0.113.0/24 protocol udp destination-port '>=1024' \
    then rate-limit 1000

# ICMP echo を破棄
$ gobgp global rib add -a ipv4-flowspec \
    match destination 198.51.100.0/24 icmp-type =8 icmp-code =0 \
    then discard

# IPv6: 送信元/宛先プレフィックス + UDP
$ gobgp global rib add -a ipv6-flowspec \
    match destination 2001:db8:1::/64 source 2001:db8:2::/48 \
          protocol udp destination-port '<=2048' \
    then discard

# 確認と撤回
$ gobgp global rib -a ipv4-flowspec
$ gobgp global rib del -a ipv4-flowspec \
    match destination 10.0.0.0/24 protocol tcp destination-port =80 then discard
```

BGP ピアから受け取る場合は、そのピアとの間で `ipv4-flowspec` / `ipv6-flowspec` AFI/SAFI をネゴシエートします（`--peer` 指定時に自動で有効化）。

### 3. カウンタ

```console
$ curl -s http://127.0.0.1:9900/stats | jq .
{
  "interface": "eth0",
  "mode": "native",
  "time": "2026-12-14T00:00:00Z",
  "global": {
    "packets": 1200,
    "bytes": 91200,
    "passed": 1180,
    "dropped": 20,
    "police_dropped": 0,
    "parse_errors": 0
  },
  "rules": [
    {
      "id": 0,
      "key": "family=ipv4;dst=10.0.0.0/24;proto=6;dport=80",
      "rule": "ipv4;dst=10.0.0.0/24;proto=6;dport=80 -> drop",
      "action": "drop",
      "source": "192.0.2.1",
      "packets": 20,
      "bytes": 1520
    }
  ]
}
```

`/healthz` は死活確認用です。

### BGP 側だけを試す（XDP なし）

```console
$ ./bin/bgpxdp --dry-run --asn 65000 --router-id 10.0.0.1 \
    --bgp-listen-port -1 --grpc-addr 127.0.0.1:50051
```

受信した FlowSpec がどのルールとして解釈されたかをログに出すので、権限のない環境での動作確認に便利です。

## 仕組み

### データプレーン (`bpf/xdp_flowspec.c`)

マップはすべて Go 側が所有します。

| マップ | 型 | 用途 |
|---|---|---|
| `rules` | HASH | rule id → `struct flow_rule` |
| `rule_index` | ARRAY | 評価順の rule id 配列 |
| `ctl` | ARRAY | `nr_rules`（評価する件数） |
| `global_stats` | PERCPU_ARRAY | 全体カウンタ（packets/bytes/pass/drop/police/parse-error） |
| `rule_stats` | PERCPU_HASH | ルール別 packets/bytes |
| `police_states` | PERCPU_HASH | ルール別トークンバケット状態 |

パケット処理の流れ:

1. Ethernet（VLAN 2 段まで）→ IPv4 / IPv6 をパース。IPv6 は Hop-by-Hop / Routing / DestOpts / Fragment / AH を最大 4 個まで辿り、L4 ヘッダ位置を特定。
2. `bpf_loop()` で `rule_index` を先頭から走査。各ルールは「プレフィックス（マスク比較）→ protocol → port → ICMP → TCP flags → DSCP → fragment」の順にマッチを確認。
3. 最初にマッチしたルールのアクションを適用（**first-match**）。`police` は per-CPU のトークンバケットで判定。
4. ルール別・全体の per-CPU カウンタを更新。

IPv6 のフラグメントは non-first fragment で L4 ヘッダが無いため、port 条件を含むルールにはマッチしません（IP 層の条件のみ評価）。

### コントロールプレーン (Go)

- `internal/control`: 組み込み GoBGP を起動し、`WatchEvent(FILTER_BEST)` で FlowSpec の best-path を購読。withdraw を先に処理してから announce を適用します。
- `internal/flowspec`: GoBGP の API パス（`api.FlowSpecNLRI` + extended communities）を `flowspec.Rule` に変換。未対応機能は `ErrUnsupported` としてスキップし、勝手に別の意味で適用しない方針です。
- `internal/xdp/bpf`: cilium/ebpf でプログラムをロードし、NLRI のキーから安定したルール ID を割り当ててマップを差分更新。インデックス更新中は一瞬 `nr_rules=0` にして fail-open（既定 PASS）にします。

ルールの評価順は「destination prefix が長い順 → source prefix が長い順 → キー昇順」です。BGP の FlowSpec には優先度の概念がないため、より具体的なプレフィックスを先に評価する実装にしています。

## テスト

```console
$ make test
$ make check
$ sudo make e2e     # privileged な docker 内で veth + 実 XDP を検証
```

`make e2e` は veth ペアを作り、実際に XDP をアタッチして

1. ルールなしで UDP が通ること
2. drop ルール投入後に 10 パケットすべてが落ち、`/stats` の drop カウンタが増えること
3. ルート撤回後に再び通ること
4. IPv6 でも同様に動くこと

を確認します（docker + iproute2 インストールのためのネットワークアクセスが必要）。

## 制限・今後の拡張

- ルール評価は線形走査です（最大 1024 ルール）。大規模化する場合は LPM trie / ビットマップによる候補絞り込みや TC + ハッシュ化を検討してください。
- redirect（VRF / nexthop 転送）、DSCP marking、packet-length、IPv6 プレフィックス offset、OR 条件は未対応です。
- FlowSpec の `terminal` ビットはパースのみで、評価は常に最初のマッチで打ち切ります。
- BGP 側は MD5 / TTL security / RPKI などの保護をしていません。本番では GoBGP のポリシー機能や隣接の保護を併用してください。
- ルール数が上限（1024）に達した場合や、マップ更新に失敗した場合はログを出して適用を中断します。

## ディレクトリ構成

```
bpf/
  xdp_flowspec.c        XDP プログラム（自己完結）
  bpf_helpers.h         最小限の BPF ヘルパ定義
cmd/bgpxdp/             デーモン本体
internal/
  control/              組み込み GoBGP + best-path watcher
  flowspec/             FlowSpec → Rule 変換（単体テストあり）
  xdp/bpf/              bpf2go 生成物 + cilium/ebpf ローダ + マップ管理
scripts/e2e.sh          実 XDP の E2E テスト
test/netprobe/          E2E 用の小さな UDP/HTTP クライアント
```

> 記録: 2026-10-17 の netns + netem 上の soak（tests/soak.sh、各プロファイル 10 秒、実ソケット、サーバーは lane 0 に 60 Hz の 200 バイト、lane 1 に予算の safe の範囲で 1000 バイトの reliable）。実機（WiFi / LTE）ではない。

## プロファイル

| 名前 | netem |
|---|---|
| wifi | delay 20ms 15ms distribution normal loss 1% rate 20mbit |
| lte | delay 50ms 30ms distribution normal loss 0.5% rate 5mbit |
| congested | delay 30ms 5ms loss 3% rate 1mbit limit 30 |
| lossy | delay 40ms 20ms loss 20% |

## 変更前（c3cb848）

| 名前 | bulk kbps | rate_safe | state max gap | 備考 |
|---|---|---|---|---|
| wifi | 29 | 64 kbps | 81 ms | 予算の上限（レート × 50 ms = 400 B）が 1000 バイトのメッセージより小さく、予算ではほぼ送れない |
| lte | 55 | 64 kbps | 105 ms | 同上 |
| congested | 37 | 79 kbps | 42 ms | 同上 |
| lossy | 61 | 64 kbps | 299 ms | 同上 |

minrtt が 4 ms（netem の正規分布ジッタの外れ値）になり、以後の全ラウンドがキュー遅延ありと判定されてレートが下限に張り付いた。

## 変更後（予算上限に 2 × mtu の下限、閾値に 2 × rttvar、基準 RTT は直近 8 ラウンドの最小、ロス率は 16 パケット以上のラウンドだけ）

| 名前 | bulk kbps | rate_safe | state max gap | lost / sent |
|---|---|---|---|---|
| wifi | 213 | 104 kbps | 76 ms | 12 / 810 |
| lte | 680 | 1296 kbps | 105 ms | 13 / 1370 |
| congested | 643 | 946 kbps | 44 ms | 55 / 1331 |
| lossy | 552 | 766 kbps | 100 ms | 266 / 1359 |

## 読み方

- サーバーのアプリは safe しか使わない（probe を使わない）ので、レートの立ち上がりは app-limited のまま 10 秒で頭打ちになる。probe を使うアプリならもっと早い。
- wifi の 20 Mbit に対して 213 kbps は、立ち上がりの遅さ（rise 500 ms）と外れ値の基準 RTT の名残。実機で rise と基準 RTT の窓を決める材料。
- state（60 Hz の unreliable sequenced）の最大間隔は lossy 以外で 100 ms 未満。
- mtu は 1471 に落ち着く（veth の 1500 から IP + UDP のヘッダ）。
- refused と dropped は全プロファイルで 0。

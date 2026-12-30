# Weir AGENTS

レイテンシ重視のメッセージ運搬路。C99 freestanding のコア（`proto/`）を C# から使う。

## 説明を書く場所

説明は、それが古くなった時に直す人が必ず目にする場所に、1 回だけ書く。
同じ話が 2 か所にあると、どちらが正しいか分からなくなる。

- API の約束と使い方: 公開ヘッダ（`ffi/weir.h`、`rt/weir_rt.h`、`sync/weir_sync.h`）のコメント
- ワイヤの形: `proto/weir_internal.h` のコメント
- なぜそう実装したか: そのコードのコメント
- なにをなぜやらないか: `docs/non-goals.md`
- 何ができるか、どう組んで動かすか: `README.md`。細かい約束は書かず、ヘッダを指す
- 測った値、試した経緯、消したものの理由: コミットメッセージ

機能を足す前に `docs/non-goals.md` を見る。
そこにあるものを足すなら、書いてある理由がもう成り立たないことを先に示し、同じコミットでその項目を消す。
やらない理由がなく、まだやっていないだけのものは、そこに書かない。

設計文書と作業の記録は、リポジトリに置かない。
識別子・コメント・`README.md` は英語、`docs/`・`AGENTS.md`・コミットメッセージは日本語で書く。
日本語は一文一行で、文の途中で折り返さない。
更新履歴、完了注記、PR 番号、強調記法は書かない。

`dotnet/Weir/Native.cs`（構造体と列挙）と `dotnet/gen_imports.py`（関数の表、`NativeImports.cs` を生成する）は公開ヘッダの鏡で、ヘッダを変えたら同じコミットで直す。
`NativeImports.cs` は手で編集せず生成し直す。

## レイヤ

- `proto/`: コア。標準ヘッダと `ffi/weir.h` 以外を include しない。`wire.c`（ワイヤ）、`crypto.c`（AEAD）、`conn.c`（接続）、`token.c`・`client.c`・`server.c`（ハンドシェイク）
- `rt/`: ソケット・時計・乱数。freestanding ではない唯一の層。`proto/` を呼ぶが、`proto/` は `rt/` を知らない。`webtransport.c` だけは外部依存（ngtcp2・nghttp3・TLS）で、つなぐものがある時だけ実体になる。どの TLS を使うかはビルドする側が選ぶので、TLS の名前は `wt_tls.h` を実装するファイル（同梱は `wt_tls_openssl.c`）の外に出さない
- `sync/`: 優先度アキュムレータ。`proto/` と同じ規約の freestanding で、`ffi/weir.h` の結果コード以外は何も知らない
- `sim/`: 決定論ネットシミュレータ。テスト専用
- `ffi/`: 公開ヘッダ一枚
- `dotnet/`: C# ラッパーとループバックテスト。`Weir.UnityCheck` は Unity 相当の条件（netstandard 2.1、C# 9、UNITY 定義）で同じソースをコンパイルするだけの検査
- `tests/`: 単体・ロス 50% マイルストーン・fuzz・freestanding 検査

依存は下から上へ流れない。`proto/` が `sim/` や `dotnet/` を知ったら設計ミス。

## 検証と完了条件

```sh
cmake -S . -B build -G Ninja -DWEIR_SANITIZE=ON && cmake --build build && ctest --test-dir build --output-on-failure
cmake -S . -B build-clang -G Ninja -DCMAKE_C_COMPILER=clang -DWEIR_SANITIZE=ON && cmake --build build-clang && ctest --test-dir build-clang
cmake -S . -B build-release -G Ninja -DCMAKE_BUILD_TYPE=Release -DWEIR_DOTNET=ON && cmake --build build-release && ctest --test-dir build-release
python3 dotnet/gen_imports.py > dotnet/Weir/NativeImports.cs
cmake -S . -B build-fuzz -G Ninja -DCMAKE_C_COMPILER=clang -DWEIR_FUZZ=ON && cmake --build build-fuzz && ./build-fuzz/fuzz_recv -max_total_time=60 -max_len=4096 && ./build-fuzz/fuzz_server -max_total_time=60 -max_len=4096
./build-fuzz/fuzz_ws -max_total_time=60 -max_len=4096 && ./build-fuzz/fuzz_pcap -max_total_time=60 -max_len=8192
cmake -S . -B build-mingw -G Ninja -DCMAKE_TOOLCHAIN_FILE=<mingw toolchain> -DCMAKE_BUILD_TYPE=Release && cmake --build build-mingw && (cd build-mingw && for t in test_wire test_crypto test_sync test_conn test_handshake test_rt; do wine ./$t.exe; done)
```

- 完了条件は 3 つのビルドで ctest 全通過（release は dotnet のループバックと Unity 相当コンパイルを含む）。`weir_recv` に届く経路を触ったら `fuzz_recv`、ハンドシェイクを触ったら `fuzz_server`、WebSocket や pcap-ng の読み戻しを触ったらそれぞれの fuzz も 60 s 通す
- push と PR のたびに、CI（`.github/workflows/ci.yml`）が Linux（x64 と ARM）の 3 つのビルド、macOS の sanitizer 版と release、Windows の MSVC の release、fuzz の 4 本を各 60 s、Chrome headless、`NativeImports.cs` が生成したままかを見る。test_rt が skipped と出したら落ちる。CI が見ないのは、FreeBSD、mingw-w64 + wine、Unity のプレイヤー、test_loss の統計の比較
- `rt/` を触ったら mingw-w64 でクロスビルドし wine でテストを回す（toolchain ファイルは `CMAKE_SYSTEM_NAME Windows` と `x86_64-w64-mingw32-gcc` の 2 行）
- WebTransport のテストは、`libngtcp2 libngtcp2_crypto_ossl libnghttp3 libssl` が pkg-config で見えるか、`WEIR_WT_LIBS` を渡した環境でだけ実体で走る（なければ test_rt が skipped と出す）。`rt/webtransport.c` か `rt/wt_tls*` を触ったら実体で走る環境で通し、`cmake --build build-release --target wt_echo && tests/wt_browser.sh build-release` で Chrome headless からも開けることを見る
- `rt/udp.c` を触ったら FreeBSD でも test_rt を回す（qemu の公式 VM イメージで十分。IPv4 の ECN の cmsg 型が Linux と違う）
- `dotnet/` を触ったら `tests/unity_player.sh` で Unity の Linux プレイヤー（Mono、`il2cpp` を付ければ IL2CPP）を組んで実行する。Unity は `UNITY` 環境変数か `~/Unity/Hub/Editor/*/Editor/Unity` から探す
- C# は .NET（LibraryImport）と Unity（DllImport、Marshal）の両方でコンパイルできる形を保つ。C# 9 と netstandard 2.1 に収まらない構文（file-scoped namespace、暗黙 using、NativeMemory）は使わない
- `freestanding` テストの出力に memcpy / memmove / memset / memcmp 以外が出たら失敗
- 損失検出・タイマー・ウィンドウ・レート制御を触ったら、test_loss の統計（完了時間、spurious、refused、qdrop）を変更前後で比べて報告する
- 完了報告にはコマンドと結果を書く。未検証のものはそう書く

## proto/ のコード規約

- C99。libc は memcpy / memmove / memset / memcmp のみ。malloc・時計・ソケット・スレッド・printf を呼ばない
- 浮動小数点、再帰、可変長配列を使わない。整数は stdint.h の固定幅型と size_t（API の戻り値 int と bool は除く）。unsigned / long は使わない
- 初期化後アロケーションなし。全状態は `weir_conn_init` が受けたメモリ塊の中
- ワイヤの読み書きは `wire.c` のプリミティブ経由。構造体をバイト列にキャストしない
- 公開構造体は blittable（固定幅フィールドのみ、ポインタなし）
- 警告はエラー（CMake の `WEIR_WARNINGS`）。gcc と clang の両方で通す
- コメントには、非自明な制約と意図だけを書く。何をしているかの説明や、過去の経緯は書かない

## 仮置き値

RTT・閾値・タイムアウト・バックオフ・予約バイトなどの定数は、実機（WiFi / LTE）で測るまでの仮置き。
値を動かしてテストを通すことはしない。根本原因を直す。
既定値を変えるなら、何を測ってその値にしたかをコミットメッセージに書く。

## テスト規約

- `tests/test_conn.c`: 直結ループバックで意味論を固定する。1 テスト 1 性質、名前は性質。設定はペーシングが効かない高レートにしてあり、ペーシングと予算は専用のケースで見る
- `tests/test_handshake.c`: クライアントとサーバーの直結。トークン・拒否・再開・リバインド・切断
- `tests/test_rt.c`: loopback の実ソケット。UDP（dual stack・ECN・バッチ・GSO）、TCP の枠付け、WebSocket、WebTransport（ピン留め・誤ピンの拒否・mtu いっぱいのデータグラム）、io_uring、RIO（まだどこでも開けないので、開けた時だけ）、各運搬路の上でのハンドシェイクと切断、pcap-ng の書き出しと読み戻しとリプレイ、セッションの記録と再生
- `tests/test_sync.c`: 優先度アキュムレータの順序・予算・飢餓なし・更新と削除
- `tests/test_loss.c`: 決定論シミュレータで到達性と静穏性。seed 固定で flaky を許さない。確率的に稀な失敗は seed スイープで炙り出し、原因を直してからスイープ側にも seed を足す
- `tests/test_rate.c`: 同じシミュレータで予算の性質。揺れ・停止・圏外・ロス・他人の通信で崩れず、細くなった経路と浅いキューでは下がる。アプリは 1 個ごとに予算を聞いて送る形で、最後の 3 分の 1 で判定する
- `tests/fuzz_recv.c`: libFuzzer。パーサが全状態に到達する脚本形式
- 新しい性質を足したら、それを壊す変更で落ちることを確認する
- 調査用の計測・ログ・実験コードはリポジトリに入れない

## コミット

- 1 コミット 1 主題。メッセージは日本語で、何を変えたかと、なぜそうしたか
- 挙動を変えるコミットは、それを固定するテストと、古くなった説明の直しを同じコミットに含める

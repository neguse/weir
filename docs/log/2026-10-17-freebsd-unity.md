> 記録: 2026-10-17 の FreeBSD と Unity プレイヤーでの実行。FreeBSD は qemu（KVM）上の 15.1-RELEASE-p5 の公式 VM イメージ、Unity は手元の 6000.3.1f1 で Linux 64 bit の Mono プレイヤーをバッチビルドして実行した。どちらも loopback で、実機の無線ではない。

## FreeBSD 15.1（qemu）

環境: FreeBSD-15.1-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2 を qemu-system-x86_64 -enable-kvm で起動し、pkg の cmake-core 3.31.12 と ninja 1.13.2、基本システムの clang 19.1.7 でビルド。ngtcp2 / nghttp3 の gnutls 版は pkg にないので WebTransport はスタブ（test_rt は skipped と出す）。

| ビルド | 結果 |
|---|---|
| -DWEIR_SANITIZE=ON | 最初は test_rt のみ失敗（11 検査）、修正後 9/9 通過 |
| Release | 同上、修正後 9/9 通過 |

落ちていたのは IPv4 の ECN の読み戻しだけ（IPv6 は通っていた）。FreeBSD の ip(4) は IP_RECVTOS を有効にすると cmsg_type = IP_RECVTOS、長さ 1 バイトで TOS を返す。Linux は cmsg_type = IP_TOS で int。rt/udp.c の ecn_from_cmsg が IP_TOS しか見ていなかったので、IP_RECVTOS（定義があれば）も同じ扱いにした。Apple も IP_RECVTOS 型なので同じ修正で届くはずだが未実行。

## Unity 6000.3.1f1（Linux プレイヤー）

環境: 手元の Unity Hub の 6000.3.1f1（Linux Build Support の Mono と IL2CPP）。空のプロジェクトに dotnet/Weir/*.cs をそのまま置き（csc.rsp は -nullable:enable と -unsafe）、Assets/Plugins/x86_64/libweir.so に build-release の共有ライブラリを置いて、-batchmode -nographics -executeMethod でビルドし、できたプレイヤーを -batchmode -nographics で実行した。テストは RuntimeInitializeOnLoadMethod から、UDP の loopback でサーバーとクライアントの接続とメッセージ到達、WebTransport のセッションとデータグラム、sync の pick を確かめ、失敗数を終了コードにする。

| バックエンド | ビルド | 実行 |
|---|---|---|
| Mono | 通過（ラッパーのソースはそのままコンパイルが通った） | 終了コード 0、ログに unity sockets / webtransport / sync: ok と WEIR_UNITY_OK |
| IL2CPP | 通過（手元の clang でネイティブ化） | 終了コード 0、同じ 4 行 |

Dedicated Server サブターゲットはモジュール未導入で使えず、通常の Player を headless で動かした。プロジェクトは dotnet/Weir.UnityPlayer に置き、tests/unity_player.sh がラッパーと共有ライブラリを入れてビルドと実行までやる。

## Chrome 138（headless）の WebTransport

tests/wt_browser.sh: wt_echo（自己署名証明書で listen、データグラムをそのまま返す）を立て、証明書の SHA-256 を serverCertificateHashes に入れたページを Chrome 138.0.7204.49 の --headless=new で開く。最初は Chrome が「WebTransport 非対応」で開かなかった。原因は nghttp3 が SETTINGS に ENABLE_WEBTRANSPORT（0x2b603742）と WT_MAX_SESSIONS（0xc671706a）を載せる手段を持たないこと。nghttp3 は制御ストリームを束縛しなくても動く（nghttp3_conn_writev_stream は tx.ctrl があれば書くだけ）ので、制御ストリームを rt/webtransport.c が自分で開いて SETTINGS を書くようにした。その後は WT_READY → WT_OK（送ったデータグラムがそのまま返る）。

| 項目 | 結果 |
|---|---|
| セッション確立（draft02 ヘッダ + 両方の SETTINGS を広告） | 開いた |
| データグラム往復 | Chrome から 5 発送って最初の 1 発がそのまま返った |
| 証明書のピン留め | SHA-256 一致で受理（P-256、有効期間 13 日 + 1 時間） |

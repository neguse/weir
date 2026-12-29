#!/bin/sh
# WebTransport against a real browser: wt_echo from the given build directory, a page that
# opens a session pinned to the certificate's SHA-256 and sends datagrams, Chrome headless.
# Usage: tests/wt_browser.sh [build-dir] [chrome binary]. Needs a build with WebTransport.
set -e
B=${1:-build-release}
CHROME=${2:-google-chrome-stable}
D=$(mktemp -d)
trap 'kill $SRV 2>/dev/null || true; rm -rf "$D"' EXIT
"$B/wt_echo" 127.0.0.1:0 40 > "$D/server.log" &
SRV=$!
for i in $(seq 50); do
    grep -q port= "$D/server.log" && break
    sleep 0.1
done
PORT=$(sed -n 's/.*port=\([0-9]*\).*/\1/p' "$D/server.log")
HASH=$(sed -n 's/.*hash=\([0-9a-f]*\).*/\1/p' "$D/server.log")
[ -n "$PORT" ] && [ -n "$HASH" ] || { echo "wt_browser: the server did not start"; cat "$D/server.log"; exit 1; }
cat > "$D/wt.html" <<HTML
<!doctype html><title>weir WebTransport</title><script>
const hash = new Uint8Array("$HASH".match(/../g).map(h => parseInt(h, 16)));
(async () => {
  try {
    const wt = new WebTransport("https://127.0.0.1:$PORT/weir", { serverCertificateHashes: [{ algorithm: "sha-256", value: hash }] });
    await wt.ready;
    console.log("WT_READY");
    const w = wt.datagrams.writable.getWriter();
    const r = wt.datagrams.readable.getReader();
    const echo = r.read();
    for (let i = 0; i < 5; i++) { await w.write(new TextEncoder().encode("hello from chrome")); await new Promise(f => setTimeout(f, 100)); }
    const got = new TextDecoder().decode((await echo).value);
    console.log(got === "hello from chrome" ? "WT_OK " + got : "WT_FAIL echo=" + got);
    wt.close();
  } catch (e) { console.log("WT_FAIL " + e); }
})();
</script>
HTML
timeout 25 "$CHROME" --headless=new --disable-gpu --no-first-run --user-data-dir="$D/profile" \
    --enable-logging=stderr --v=0 "file://$D/wt.html" > "$D/chrome.log" 2>&1 || true
grep -o 'CONSOLE.*WT_[A-Z]*[^"]*' "$D/chrome.log" | sed 's/.*"\(WT_[^"]*\)".*/\1/' || true
"$CHROME" --version 2>/dev/null | head -1
sleep 1
kill $SRV 2>/dev/null || true
wait $SRV 2>/dev/null || true
cat "$D/server.log"
grep -q '"WT_OK' "$D/chrome.log" && grep -q 'session 0 open' "$D/server.log"

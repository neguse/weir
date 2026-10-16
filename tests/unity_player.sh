#!/bin/sh
# Builds dotnet/Weir.UnityPlayer as a Linux player with the local Unity editor and runs it
# headless: the C# wrapper as checked in, the shared library from the given build
# directory, UDP, WebTransport and sync on the loopback. Not a ctest test: it needs an
# editor (UNITY, or the first under ~/Unity/Hub/Editor) with Linux build support.
# Usage: tests/unity_player.sh [build-dir] [mono|il2cpp]
set -e
B=${1:-build-release}
BACKEND=${2:-mono}
R=$(cd "$(dirname "$0")/.." && pwd)
P=$R/dotnet/Weir.UnityPlayer
UNITY=${UNITY:-$(ls -d "$HOME"/Unity/Hub/Editor/*/Editor/Unity "$HOME"/Unity/Hub/Editor/*/Unity 2>/dev/null | head -1)}
[ -x "$UNITY" ] || { echo "unity_player: no Unity editor; set UNITY"; exit 2; }
[ -f "$B/libweir.so" ] || { echo "unity_player: no $B/libweir.so"; exit 2; }
rm -rf "$P/Assets/Weir" "$P/Assets/Plugins" "$P/Build"
mkdir -p "$P/Assets/Weir" "$P/Assets/Plugins/x86_64" "$P/Build"
cp "$R"/dotnet/Weir/*.cs "$P/Assets/Weir/"
cp "$B/libweir.so" "$P/Assets/Plugins/x86_64/"
LOG=$P/Build/editor-$BACKEND.log
IL=
[ "$BACKEND" = il2cpp ] && IL=-il2cpp
"$UNITY" -batchmode -nographics -quit -projectPath "$P" -executeMethod Builder.Build $IL -logFile "$LOG" > /dev/null 2>&1 || true
grep -q "WEIR_BUILD_RESULT Succeeded" "$LOG" || {
    echo "unity_player: build failed, see $LOG"
    grep -n "error CS\|Error building\|WEIR_BUILD_RESULT" "$LOG" | head
    exit 1
}
PLOG=$P/Build/player-$BACKEND.log
set +e
timeout 120 "$P/Build/$BACKEND/WeirPlayer.x86_64" -batchmode -nographics -logFile "$PLOG"
CODE=$?
set -e
grep "unity .*: ok\|WEIR_UNITY\|CHECK failed\|exception" "$PLOG" || true
echo "player exit $CODE"
[ "$CODE" -eq 0 ] && grep -q WEIR_UNITY_OK "$PLOG"

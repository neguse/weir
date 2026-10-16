#!/bin/sh
# Soak over emulated links in a network namespace: a veth pair with netem on both ends.
# Needs root (sudo) and Linux. Usage: tests/soak.sh <build dir> [seconds]
# Profiles below approximate WiFi, LTE and a congested home link; add your own.
set -e
BUILD=${1:-build-release}
SECS=${2:-10}
NS=weirsoak
SOAK=$(cd "$(dirname "$0")/.." && pwd)/$BUILD/soak_rt
[ -x "$SOAK" ] || { echo "build soak_rt first: cmake --build $BUILD --target soak_rt"; exit 2; }
cleanup() { sudo ip netns del $NS 2>/dev/null || true; sudo ip link del weir0 2>/dev/null || true; }
trap cleanup EXIT
cleanup
sudo ip netns add $NS
sudo ip link add weir0 type veth peer name weir1
sudo ip link set weir1 netns $NS
sudo ip addr add 10.77.0.1/24 dev weir0
sudo ip link set weir0 up
sudo ip netns exec $NS ip addr add 10.77.0.2/24 dev weir1
sudo ip netns exec $NS ip link set weir1 up
sudo ip netns exec $NS ip link set lo up
run_profile() {
  name=$1; shift
  echo "== $name: $*"
  sudo tc qdisc replace dev weir0 root netem "$@"
  sudo ip netns exec $NS tc qdisc replace dev weir1 root netem "$@"
  sudo ip netns exec $NS "$SOAK" 10.77.0.2:4777 - $SECS server > /tmp/weir_soak_server.txt 2>&1 &
  SRV=$!
  sleep 0.3
  "$SOAK" 10.77.0.1:0 10.77.0.2:4777 $SECS client
  wait $SRV
  cat /tmp/weir_soak_server.txt
}
run_profile wifi delay 20ms 15ms distribution normal loss 1% rate 20mbit
run_profile lte delay 50ms 30ms distribution normal loss 0.5% rate 5mbit
run_profile congested delay 30ms 5ms loss 3% rate 1mbit limit 30
run_profile lossy delay 40ms 20ms loss 20%

# Weir

Latency-first message transport for games, written as a sans-IO C99 core.
The core never touches sockets, clocks, threads or an allocator: the caller feeds
datagrams and time in, pulls datagrams and events out.

```
ffi/weir.h   public header; the whole API
proto/       C99 freestanding core: wire format, AEAD, ack ranges, RACK/PTO loss detection,
             lanes, fragmentation, four delivery modes, tagged ack/loss notification,
             connect tokens, client and server handshake
rt/          runtime: UDP (dual stack, DSCP, ECN, batched on Linux) and TCP transports,
             clocks, randomness, pump loops for the core, pcap-ng capture
sync/        optional priority accumulator for replication (opaque ids, priority, cost)
sim/         deterministic network simulator (delay, jitter, loss, bandwidth queue)
tests/       unit tests, loss-50% milestone test, socket tests, libFuzzer harnesses
dotnet/      C# wrapper (LibraryImport, DllImport for Unity) for the core and the runtime,
             and its loopback tests
```

Design choices with their rationale and what would overturn them are in `docs/stance.md`
(Japanese); conventions for contributors and coding agents are in `AGENTS.md`.

The API and the wire format still change without notice, so build both ends from the same
commit. The cryptography and the handshake are written here, and nobody outside has reviewed
them.

## Unity

The C# sources in `dotnet/Weir` compile in Unity 2021.2 or later without changes: under
`UNITY_5_3_OR_NEWER` the imports are `DllImport` (generated into `NativeImports.cs` by
`dotnet/gen_imports.py`, which also emits the `LibraryImport` form for .NET) and memory
comes from `Marshal`. Desktop players load the shared library `weir` from `Plugins/`;
iOS, tvOS, visionOS and WebGL players link `libweir_full.a` statically through
`__Internal`. Trace hooks must be `[UnmanagedCallersOnly]` static methods, which IL2CPP
supports as of that version. `dotnet/Weir.UnityPlayer` is a check project: `tests/unity_player.sh`
copies the wrapper and the shared library into it, builds a Linux player with the local
editor (Mono, or IL2CPP with `il2cpp`) and runs it headless; both passed with Unity 6000.3.1f1.

`tests/soak.sh` runs a server and a client over real sockets in a network namespace with
netem profiles (WiFi, LTE, a congested link, heavy loss); it needs root and is not a
test. The numbers it gave are in `docs/log/`.

## Build and test

```
cmake -S . -B build -G Ninja -DWEIR_SANITIZE=ON
cmake --build build && ctest --test-dir build --output-on-failure
```

Options: `WEIR_SANITIZE` (ASan + UBSan), `WEIR_FUZZ` (clang libFuzzer targets
`fuzz_recv`, `fuzz_server`, `fuzz_ws` and `fuzz_pcap`), `WEIR_DOTNET` (runs
`dotnet/Weir.Tests` against the shared library), `WEIR_WEBTRANSPORT` (on by default; the
WebTransport transport is built where the libraries under it are found, and the test for it
is skipped otherwise).
The `freestanding` test fails if `proto/` needs any symbol beyond memcpy, memmove,
memset and memcmp.

MSVC builds all of it as well. There the static core is `weir_static.lib`, because `weir.lib` is
what programs link to use the DLL.

WebTransport stands on ngtcp2 (QUIC), nghttp3 (HTTP/3) and a TLS library of your choice.
Unless told otherwise, the build takes OpenSSL 3.5 or later, where pkg-config finds
`libngtcp2`, `libngtcp2_crypto_ossl`, `libnghttp3` and `libssl`: Homebrew's `libngtcp2` and
`libnghttp3` bring them, and so do vcpkg's `ngtcp2[openssl]` and `nghttp3`. To choose yourself,
say what to link in `WEIR_WT_LIBS`: CMake targets, or libraries whose headers the compiler
finds, with ngtcp2's helper for that TLS library among them.

```
set(WEIR_WT_LIBS ngtcp2 ngtcp2_crypto_boringssl nghttp3 ssl crypto)
add_subdirectory(weir)
```

BoringSSL, AWS-LC and LibreSSL need no more than that: `rt/wt_tls_openssl.c` is written for
them as well. For any other, `WEIR_WT_TLS` is the full path of a file of yours that implements
the few functions in `rt/wt_tls.h`.

## Wire format

Datagram: first byte `0b0000_1kpp` (8..15, free in RFC 7983 / RFC 9443 demultiplexing;
`k` key phase, `pp` packet number length - 1), connection id (0..8 bytes,
length fixed per direction), truncated packet number, then frames. Each frame is
type, varint length, body; unknown types are skipped and still acknowledged.
First bytes 4..7 are reserved for handshake packets carrying a version.

Frames: PADDING 0x00, PING 0x01, ACK 0x02 (QUIC-style ranges and ack delay; one per
packet is processed), MSG 0x10..0x17 (bit 0 reliable, bit 1 ordered or sequenced,
bit 2 fragmented; body starts with the lane, then the sequence number for every mode
but unreliable, then the message's total length and this fragment's byte offset when
fragmented).

The frames are sealed with ChaCha20-Poly1305: the header is associated data, the nonce
is the packet number, a 16-byte tag ends the datagram. Each direction has its own key
(`send_key` / `recv_key`); every datagram is authenticated before anything is parsed.
`weir_conn_set_crypto` swaps the AEAD implementation.

## Lanes and messages

`weir_send` takes a `weir_msg`: lane, mode, tag, and for unreliable modes an optional
slot and deadline. Lanes are scheduled by strict priority, then by weight among equal
priorities (weighted fair queuing, chunk by chunk). The peer's room for reliable messages
is shared the same way, message by message: while a large one waits for enough of it,
lanes of lower priority start none, and lanes of equal priority leave it its share. Within
a lane, what was lost goes first, then messages leave in the order they were sent. Each
lane keeps its own reliable sequence spaces, so a lane waiting for a lost head never
holds another lane back; the receive window and buffers are per lane. A slot is a
latest-value channel: a newer message expires the unsent one it finds there
(`WEIR_EV_EXPIRED`), while a message already on the wire is left alone. A deadline
expires a message not yet on the wire.

## Connecting

A backend that shares `server_key` with the server issues a connect token
(`weir_token_write`): fresh keys for one connection, the client id and 64 bytes of user
data, the private part sealed for the server. `weir_client` sends it in a REQUEST padded
to 1024 bytes; the server answers with a CHALLENGE whose cookie carries everything it will
need, bound to the source address, so it keeps no state until the client's RESPONSE proves
it holds the token's key. ACCEPT assigns the connection id and a resume token: a connect
token issued by the server itself, accepted in one round trip without a challenge. Tokens
are single use and expire; version mismatches, full servers and bad tokens are reported
to the client in a sealed ACCEPT. Requests are rate limited per source address.

`weir_server` keeps a fixed pool of connections looked up by the 8-byte connection id on
every client datagram; authenticated datagrams from a new source address move the client
there (NAT rebind), at most once per `rebind_interval_us`. Either side ends a connection
with CLOSE (`weir_conn_close`, `weir_client_close`, `weir_server_disconnect`); the peer
reports `WEIR_EV_CLOSED`. However a connection ends, every message not yet acknowledged
is reported `WEIR_EV_LOST`, so what to send again after reconnecting is exact.

## Send budget and rate control

`weir_budget_get` takes the message that the application would send next, and returns how many
payload bytes may go now in messages like it: `safe_bytes` is what the network has carried
without queueing, `probe_bytes` what it may try on top (a quarter of safe, zero at
`max_rate_bps`). Ask before each message and send it if the sum covers it; one answer is good
for several that are alike:

```c
weir_msg m = {.mode = WEIR_RELIABLE_ORDERED, .lane = 1};
weir_budget b;
weir_budget_get(c, now, &m, len, &b);
if (b.safe_bytes + b.probe_bytes >= len) weir_send(c, &m, data, len);
```

Overhead is already taken off and what is queued but unsent is not offered twice. The budget
holds what the rate lets through in fifty milliseconds, or from one read to the next where
that usually takes longer, up to a second. What goes out beyond it comes off the next offers,
up to as much. The offer closes while more is in flight than the safe rate accounts for, so
it stops soon after the acks do. The transport drops nothing: data beyond the budget queues
and leaves in `pacing_quantum_us` bursts, at up to a quarter more than safe and probe allow,
so that an offer is used up before the next. Only an application that keeps to the budget
stays within `max_rate_bps` on average. Acks, probes and CLOSE are never held.

`weir_send` takes what the budget covers. A message holds its bytes of the send buffer until
it is acknowledged, or lost if nothing resends it. The budget fills three quarters of
`send_bytes`, and seven eighths of what counts messages: `max_messages`, `max_chunks` and the
`reliable_window` of its lane and mode. The rest is for what the application sends whatever
the budget says, such as state updates.

A message of any length gets its turn. One that is longer than what the budget holds is
offered whole once half of that has gathered, and all of it comes off the next offers. One
that needs more than the shares above is offered when nothing else is there. `weir_send`
refuses one that needs more than all of `send_bytes` or `max_chunks` (`WEIR_E_TOOBIG`).

Bulk data over a path that loses packets needs room for the few round trips a resend can
take: `send_bytes` for the bytes sent meanwhile, and `reliable_window` for the messages,
since it counts on from the oldest one not yet acknowledged. The peer's `recv_bytes` holds
the ordered messages that wait for a missing one: a smaller one slows bulk data down, but
does not stop the connection as long as each message fits in seven eighths of it.

Once a round trip the safe rate moves towards 5/4 of the rate at which bytes left the
path, with `rate_rise_us` as the time constant. An application that sends little does not
lower it. Four things do:

- Delay. The usual rtt is the lowest median of 32 samples in the last ten seconds, and a
  packet is late when it exceeds that by the larger of an eighth and 5 ms. How late says
  nothing, since a Wi-Fi stall looks worse than a full queue. But jitter and stalls let
  some packets through in time, and a standing queue none. So the rate is cut only when
  every packet sent after the lateness was noticed is late as well, for a round trip and
  16 packets, and the cut is an experiment: it goes to 7/8 of what was delivered. If the
  delay shrinks by a quarter, the queue was ours and the cut stays. If not, it is someone
  else's, so the rate returns and the delay counts as usual. A sender that fills less than
  half of the path and does not pile up packets in it skips the experiment.
- Loss. It is counted over everything sent in a round trip, and over 64 packets at least: a
  burst that is too long for a queue loses its end, and its first packets tell nothing. A
  full queue goes on delivering, so its drops are spread among what arrives. A radio out of
  reach delivers nothing, so the longest run of losses is left out. When less than 7/8 of
  what usually gets through does, twice in a row and with at least half of the safe rate in
  use, the same experiment runs. What is still lost then is the path's own and counts as
  usual for ten seconds. The rate returns, less the share of it that was lost to a queue of
  ours.
- ECN CE marks move it towards 7/8, with `rate_fall_us` as the time constant.
- Two probe timeouts in a row halve it, until packets come back in the usual time again.

`weir_signals_get` exposes rtt, queueing delay, trend, loss and CE rates, the three rates,
queue depths and whether the application was the limit. `weir_set_rate_bounds` changes
the bounds at run time; `weir_probe` sends padding to use the probe budget.

`weir_recv_ecn` and `weir_server_recv_ecn` take the datagram's ECN codepoint; CE counts
travel back in ACK frames.
`weir_conn_set_trace` installs a hook called for every packet sent, received, acked,
lost or dropped and every rate change. `weir_stats` splits bytes sent into payload,
retransmissions, headers and tags, acks, pings and padding.

## Replication helper

`sync/weir_sync.h` is the TNL / Halo Reach priority accumulator as a module above the
transport, one instance per receiver. The application registers opaque ids with a
priority (its own scoring: relevance, importance, area of interest) and a cost estimate;
each tick `weir_sync_pick` accumulates every priority and returns the most overdue ids
that fit a byte budget: what `weir_budget_get` says to the messages they will go in. Picked
ids start again from zero, so nothing starves. The module knows nothing about what an id is.

## Runtime

`rt/weir_rt.h` is the only part that touches the operating system. A transport
(`weir_rt`) puts datagrams in, takes them out and answers its MTU; addresses are opaque
bytes (family, port, ip). `weir_rt_udp_open` gives a UDP socket, dual stack when bound to a v6 address, with DSCP
and ECN marks on the IP header (marks are read back on POSIX only; the Windows path
sends them but reports none) and `recvmmsg` / `sendmmsg` batches on Linux. What goes wrong with
one datagram or one peer stops neither a receive nor a batch: that datagram is gone, as if the
network had lost it, and the next one has its turn. `weir_rt_tcp_connect` / `weir_rt_tcp_listen` give a stream carrying
length-framed datagrams for networks where UDP does not pass; the core runs on it
unchanged, with the head-of-line blocking a stream brings. `weir_rt_ws_connect` /
`weir_rt_ws_accept` do the same as WebSocket binary frames (ws://, no TLS) for browsers
and HTTP-only paths. `weir_rt_wt_connect` / `weir_rt_wt_listen` / `weir_rt_wt_accept` carry
them as HTTP/3 datagrams in a WebTransport session (QUIC, HTTP/3 and TLS 1.3 come from outside,
see [Build and test](#build-and-test)); the client pins the server certificate's
SHA-256, as a browser's `serverCertificateHashes` does, and `weir_rt_wt_selfsigned` makes a
development certificate; `tests/wt_browser.sh` opens a session from headless Chrome. On Linux, equal-sized datagrams to one peer in a batch leave as one
segmented send (UDP GSO), and `weir_rt_uring_open` puts a UDP socket's receives and
sends on an io_uring; over loopback that is slower than the plain batches, so measure first. `weir_rt_server_pump` and
`weir_rt_client_pump` move everything between a transport and the core in one call, and what
the transport has no room for goes with the next;
`weir_rt_wait_ms` turns the core's next timeout into a wait. `weir_pcap_open` writes a
pcap-ng capture (datagrams inside synthetic IP + UDP headers, keys in a local block);
`weir_pcap_open_read` reads one back and `weir_pcap_replay` feeds one endpoint's incoming
datagrams into a fresh connection at their recorded times, so the receive side of a
session, decryption included, runs again. `weir_rec_open` records a whole session at the
API instead, sends included, and `weir_replay` runs it again on a fresh connection and
compares every datagram and event that comes out, byte for byte. `weir_rt_rio_open` is
to be the Windows registered I/O counterpart of the ring, and does not open yet: Windows gives
registered I/O only to a socket that was made for it, and a transport's is not.
Every push is tested on Linux (x86-64 and ARM), macOS (ARM) and Windows; FreeBSD has been, in
a VM.

## Path MTU

`mtu` (1200) is the datagram size that always passes and the size messages are cut into.
With `max_mtu` above it, the connection probes the path with padded PINGs, first at
`max_mtu`, then by binary search between what passed and what did not, and emits datagrams
as large as the last size that was acknowledged (`mtu_in_use`). Messages are cut into
chunks at the size in use when sent; fragments carry byte offsets, so when the path
shrinks a queued chunk is re-cut and the receiver merges whatever ranges arrive. With no
chunk free for the rest, only the part that fits goes, and the rest once that has arrived.
Six large data datagrams lost in a
row with none acknowledged drop the size back to `mtu`; a minute later the search starts
again, riding on traffic, never waking an idle connection. After a second timeout in a row
the probes are no larger than `mtu`, so a connection with nothing but large datagrams on
the way learns of their loss too. Datagrams up to `max_mtu` are
accepted; the runtime sets don't-fragment so that oversized probes vanish instead of being
split. FreeBSD has no way to ask that for the v4 peers of a dual-stack socket.

## Key rotation and send aggregation

`weir_conn_rotate_keys` moves both directions to the next keys, derived one way from the
current ones (HChaCha20 with a fixed label), so an old key cannot be recovered from a new
one. The key phase bit in the header tells the peer, which follows with its own rotation;
late packets of the previous key still open; a further rotation waits until a packet under
the new key was acknowledged. `key_update_packets` rotates automatically by count.
`send_aggregate_us` holds fresh data for that long so it leaves in fewer, fuller datagrams
(radio wake-ups on mobile); resends, acks, keepalives and probes never wait.

## Keepalive and sleep

With `keepalive_us` set, a PING goes out after that long without sending anything, so NAT
bindings stay alive and a dead peer is noticed while idle (after three intervals, or
`peer_timeout_us` if longer). With `keepalive_max_us` above it the interval is learned:
each answered keepalive stretches it by a quarter, and when the server moves the client to
a new source address it says so in a REBIND frame, which shrinks the interval and stops the
growth. A clock jump of more than half the peer timeout between two calls, or an explicit
`weir_conn_resume`, restarts the timers instead of declaring the peer dead.

## Loss detection

RACK/PTO as in RFC 9002, with the reordering tolerance of RFC 8985: a packet acknowledged
after it was declared lost counts as a spurious loss (`packets_lost_spurious`), widens the
time threshold by `min_rtt / 4` per RTT, and the packet threshold follows the largest
reordering seen. Both relax after 16 loss rounds without new evidence. Probe timeouts
back off to `2^pto_backoff_max` and send two probes each. They carry the oldest piece of
data, and from the second unanswered timeout on one of the two carries the others in turn:
the peer may be unable to hold the oldest before it has another. After `peer_timeout_us`
without any datagram from the peer while data is outstanding, `WEIR_EV_TIMEOUT` is reported
and the connection stops.

## Configuration

Peers must agree on connection ids, keys, `mtu`, `lane_count` and `reliable_window` out
of band. The window bounds the sequence span in flight per lane and reliable mode. Bytes
are flow controlled as well: the receiver advertises in FLOW frames how many reliable
bytes it can take (seven eighths of its buffer on top of what its application is done
with; the last eighth stays for unreliable messages), and the sender holds fresh
reliable messages, whole, at that credit; a message once begun is never held, so a
receiver never waits on a fragment the sender may not send. Unreliable messages need no
credit and pass the reliable ones that wait for it. The handshake carries each side's
credit, so a reliable message the peer could never hold is refused (`WEIR_E_TOOBIG`; one
queued before connecting comes back as `WEIR_EV_LOST`). Raw connections start from
`initial_peer_credit` and have to keep to that limit themselves: a longer message waits
forever, and so do reliable ones of lanes after it. Ordered messages that wait for a
missing one always leave it room: `weir_poll` closes the gaps in the buffer, and the
places for a whole window in every lane come on top of `max_recv_messages`. A datagram
the receiver cannot hold, because the application polls too rarely or too many messages
are there only in part, is refused (`packets_refused`) and comes again later.

`lane_timeout_us` shortens the silence allowed while that lane has data in flight, so an
input lane can detect a dead peer faster than the connection's `peer_timeout_us`.

## Not here

Every constant is a placeholder until measured on WiFi and cellular links. The reasons are in
`docs/stance.md`.

## License

MIT, see `LICENSE`. What WebTransport links has licenses of its own: ngtcp2 and nghttp3 are
MIT, and the TLS library is the one the build chose.

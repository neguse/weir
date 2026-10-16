# Weir

Latency-first message transport for games, written as a sans-IO C99 core.
The core never touches sockets, clocks, threads or an allocator: the caller feeds
datagrams and time in, pulls datagrams and events out.

```
ffi/weir.h   public header; the whole API
proto/       C99 freestanding core: wire format, ack ranges, RACK/PTO loss detection,
             fragmentation, four delivery modes, tagged ack/loss notification
sim/         deterministic network simulator (delay, jitter, loss, bandwidth queue)
tests/       unit tests, loss-50% milestone test, libFuzzer harness
dotnet/      C# wrapper (LibraryImport) and its loopback test
```

## Build and test

```
cmake -S . -B build -G Ninja -DWEIR_SANITIZE=ON
cmake --build build && ctest --test-dir build --output-on-failure
```

Options: `WEIR_SANITIZE` (ASan + UBSan), `WEIR_FUZZ` (clang libFuzzer target
`fuzz_recv`), `WEIR_DOTNET` (runs `dotnet/Weir.Tests` against the shared library).
The `freestanding` test fails if `proto/` needs any symbol beyond memcpy, memmove,
memset and memcmp.

## Wire format

Datagram: first byte `0b0000_1kpp` (8..15, free in RFC 7983 / RFC 9443 demultiplexing;
`k` key phase reserved, `pp` packet number length - 1), connection id (0..8 bytes,
length fixed per direction), truncated packet number, then frames. Each frame is
type, varint length, body; unknown types are skipped and still acknowledged.
First bytes 4..7 are reserved for handshake packets carrying a version.

Frames: PADDING 0x00, PING 0x01, ACK 0x02 (QUIC-style ranges and ack delay),
MSG 0x10..0x17 (bit 0 reliable, bit 1 ordered or sequenced, bit 2 fragmented).

## Not in this milestone

Encryption, lanes, handshake and connection tokens, congestion control and the send
budget API, keepalive, PMTUD, runtime socket drivers. Peers must agree on the
connection ids and on `max_messages` (the receive window) out of band for now.

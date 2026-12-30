# Weir

Latency-first message transport for games, written as a sans-IO C99 core.
The core never touches sockets, clocks, threads or an allocator: the caller feeds
datagrams and time in, and pulls datagrams and events out.

- It carries messages, reliable or not and ordered or not, in up to 16 lanes with
  priorities and weights. A lost message holds back only the ordered ones after it in its
  lane.
- It tells the application which of its messages arrived and which were lost.
- It tells the application how many bytes may go now. An application that keeps to that
  sends less when the network takes less, instead of making its messages wait in a queue.
- A server holds its clients in fixed memory. A client comes with a token from a backend.
  When its connection ends, because its address has changed or for any other reason, it comes
  back with the same token.
- What a connection carries is encrypted and authenticated.
- Datagrams go over UDP. Where UDP does not pass, the same core runs over TCP, WebSocket or
  WebTransport.

The API and the wire format still change without notice, so build both ends from the same
commit. The cryptography and the handshake are written here, and nobody outside has reviewed
them. The defaults were tuned on simulated links, not on real WiFi or cellular ones.

## Layout

```
ffi/weir.h   public header of the core
proto/       C99 freestanding core: wire format, AEAD, ack ranges, RACK/PTO loss detection,
             rate control, lanes, fragmentation, connect tokens, client and server handshake
rt/          runtime: UDP, TCP, WebSocket and WebTransport, clocks, randomness, pump loops
             for the core, pcap-ng captures, recorded sessions
sync/        optional priority accumulator for replication (opaque ids, priority, cost)
sim/         deterministic network simulator (delay, jitter, loss, bandwidth queue)
tests/       unit tests, loss-50% milestone test, socket tests, libFuzzer harnesses
dotnet/      C# wrapper (LibraryImport, DllImport for Unity) for the core and the runtime,
             and its loopback tests
```

Each thing is described once, next to the code that does it:

- `ffi/weir.h`: every call and every setting of the core
- `rt/weir_rt.h`: the transports, the pumps, captures and recordings
- `sync/weir_sync.h`: the replication helper
- `proto/weir_internal.h`: the wire format
- `proto/conn.c`: how loss detection, rate control and path MTU discovery work
- `docs/non-goals.md` (Japanese): what weir leaves out, and why
- `AGENTS.md` (Japanese): conventions for contributors and coding agents

For a server and a client over real sockets, start from `tests/soak_rt.c` in C or
`dotnet/Weir.UnityPlayer/Assets/WeirUnityTest.cs` in C#.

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

Every push is tested on Linux (x86-64 and ARM), macOS (ARM) and Windows. Two checks are not
part of `ctest`. `tests/wt_browser.sh` opens a WebTransport session from headless Chrome.
`tests/soak.sh` runs a server and a client over real sockets in a network namespace with
netem profiles (WiFi, LTE, a congested link, heavy loss), and needs root.

## Unity

The C# sources in `dotnet/Weir` compile in Unity 2021.2 or later without changes: under
`UNITY_5_3_OR_NEWER` the imports are `DllImport` (generated into `NativeImports.cs` by
`dotnet/gen_imports.py`, which also emits the `LibraryImport` form for .NET) and memory
comes from `Marshal`. Desktop players load the shared library `weir` from `Plugins/`;
iOS, tvOS, visionOS and WebGL players link `libweir_full.a` statically through
`__Internal`. `dotnet/Weir.UnityPlayer` is a check project: `tests/unity_player.sh` copies
the wrapper and the shared library into it, builds a Linux player with the local editor
(Mono, or IL2CPP with `il2cpp`) and runs it headless; both passed with Unity 6000.3.1f1.

## License

MIT, see `LICENSE`. What WebTransport links has licenses of its own: ngtcp2 and nghttp3 are
MIT, and the TLS library is the one the build chose.

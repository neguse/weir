using System;
using System.Runtime.InteropServices;

namespace Weir
{
    /// <summary>
    /// A server: one socket's worth of connections in fixed memory. What answers a datagram comes
    /// back from Receive; data leaves through Emit with its destination address. Not thread-safe.
    /// </summary>
    public sealed unsafe class Server : IDisposable
    {
        private void* _mem;
        private void* _server;
        private WeirServerEvent* _events;
        private readonly int _eventCapacity;
        private readonly Connection?[] _connections;

        /// <summary>Bytes an address buffer handed to Emit must hold.</summary>
        public const int AddressMax = Native.AddrMax;

        public static WeirServerConfig DefaultConfig()
        {
            WeirServerConfig cfg;
            Native.weir_server_config_default(&cfg);
            return cfg;
        }

        /// <summary>seed: 32 random bytes, drawn anew for each server.</summary>
        public Server(in WeirServerConfig config, ReadOnlySpan<byte> seed, ulong nowUs)
        {
            if (seed.Length != 32) throw new ArgumentOutOfRangeException(nameof(seed));
            WeirServerConfig cfg = config;
            nuint size = Native.weir_server_size(&cfg);
            if (size == 0) throw new ArgumentException("invalid configuration", nameof(config));
            _mem = Mem.AlignedAlloc(size, 16);
            fixed (byte* s = seed)
            {
                _server = Native.weir_server_init(_mem, size, &cfg, s, nowUs);
            }
            if (_server == null)
            {
                Mem.AlignedFree(_mem);
                throw new ArgumentException("weir_server_init failed", nameof(config));
            }
            _eventCapacity = checked((int)cfg.MaxClients * 4);
            _events = (WeirServerEvent*)Mem.Alloc((nuint)_eventCapacity * (nuint)sizeof(WeirServerEvent));
            _connections = new Connection?[cfg.MaxClients];
        }

        internal void* Handle
        {
            get
            {
                ThrowIfDisposed();
                return _server;
            }
        }

        public uint MaxClients
        {
            get
            {
                ThrowIfDisposed();
                return Native.weir_server_max_clients(_server);
            }
        }

        /// <summary>
        /// Feeds one datagram from addr. When the result's replyLength is nonzero, reply holds an
        /// answer to send to addr; reply must hold at least Mtu bytes.
        /// </summary>
        public Result Receive(ReadOnlySpan<byte> datagram, ReadOnlySpan<byte> addr, ulong nowUs, ulong wallS,
                              Span<byte> reply, out int replyLength)
        {
            return Receive(datagram, addr, Ecn.None, nowUs, wallS, reply, out replyLength);
        }

        /// <summary>Receive with the datagram's ECN codepoint; CE marks reach the client's rate control.</summary>
        public Result Receive(ReadOnlySpan<byte> datagram, ReadOnlySpan<byte> addr, Ecn ecn, ulong nowUs, ulong wallS,
                              Span<byte> reply, out int replyLength)
        {
            ThrowIfDisposed();
            nuint rn;
            int r;
            fixed (byte* d = datagram, a = addr, rp = reply)
            {
                r = Native.weir_server_recv_ecn(_server, d, (nuint)datagram.Length, a, (nuint)addr.Length, (uint)ecn,
                                                nowUs, wallS, rp, (nuint)reply.Length, &rn);
            }
            replyLength = (int)rn;
            return (Result)r;
        }

        /// <summary>Next datagram from any connection; addr receives its destination. 0 if none. An empty buffer is for
        /// want of room, as in Connection.Emit. A client that was replaced is still told so after its Release, when
        /// client may be the number of another.</summary>
        public int Emit(Span<byte> buffer, Span<byte> addr, out int addrLength, out uint client, ulong nowUs)
        {
            ThrowIfDisposed();
            if (addr.Length < AddressMax) throw new ArgumentOutOfRangeException(nameof(addr));
            nuint alen, n;
            uint cl;
            fixed (byte* b = buffer, a = addr)
            {
                n = Native.weir_server_emit(_server, b, (nuint)buffer.Length, a, &alen, &cl, nowUs);
            }
            addrLength = n == 0 ? 0 : (int)alen;
            client = cl;
            return (int)n;
        }

        public ulong NextTimeoutUs
        {
            get
            {
                ThrowIfDisposed();
                return Native.weir_server_next_timeout(_server);
            }
        }

        /// <summary>Connection and disconnection events; the span is valid until the next Poll.</summary>
        public ReadOnlySpan<WeirServerEvent> Poll()
        {
            ThrowIfDisposed();
            nuint n = Native.weir_server_poll(_server, _events, (nuint)_eventCapacity);
            return new ReadOnlySpan<WeirServerEvent>(_events, (int)n);
        }

        /// <summary>The client's connection, or null if the slot is free.</summary>
        public Connection? ConnectionOf(uint client)
        {
            ThrowIfDisposed();
            void* c = Native.weir_server_conn(_server, client);
            if (c == null)
            {
                _connections[client]?.Dispose();
                _connections[client] = null;
                return null;
            }
            return _connections[client] ??= new Connection(c);
        }

        public ReadOnlySpan<byte> UserData(uint client)
        {
            ThrowIfDisposed();
            byte* p = Native.weir_server_user_data(_server, client);
            return p == null ? ReadOnlySpan<byte>.Empty : new ReadOnlySpan<byte>(p, Native.UserData);
        }

        public ulong ClientId(uint client)
        {
            ThrowIfDisposed();
            return Native.weir_server_client_id(_server, client);
        }

        public ReadOnlySpan<byte> ClientAddress(uint client)
        {
            ThrowIfDisposed();
            nuint len;
            byte* p = Native.weir_server_client_addr(_server, client, &len);
            return p == null ? ReadOnlySpan<byte>.Empty : new ReadOnlySpan<byte>(p, (int)len);
        }

        public void Disconnect(uint client)
        {
            ThrowIfDisposed();
            Native.weir_server_disconnect(_server, client);
        }

        /// <summary>Frees a slot reported Disconnected once its connection has been polled dry.</summary>
        public void Release(uint client)
        {
            ThrowIfDisposed();
            _connections[client]?.Dispose();
            _connections[client] = null;
            Native.weir_server_release(_server, client);
        }

        private void ThrowIfDisposed()
        {
            if (_server == null) throw new ObjectDisposedException(nameof(Server));
        }

        public void Dispose()
        {
            if (_server == null) return;
            foreach (var c in _connections) c?.Dispose();
            Mem.Free(_events);
            Mem.AlignedFree(_mem);
            _events = null;
            _mem = null;
            _server = null;
            GC.SuppressFinalize(this);
        }

        ~Server() => Dispose();
    }
}

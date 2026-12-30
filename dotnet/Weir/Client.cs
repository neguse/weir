using System;
using System.Runtime.InteropServices;

namespace Weir
{
    /// <summary>Connect tokens, written by the backend that shares the server key with the server.</summary>
    public static unsafe class Token
    {
        public const int Size = Native.TokenSize;

        /// <summary>random is 88 bytes the issuer drew: two keys and a nonce.</summary>
        public static byte[] Write(ReadOnlySpan<byte> serverKey, uint version, ulong expireS, ulong clientId,
                                   ReadOnlySpan<byte> userData, ReadOnlySpan<byte> random)
        {
            if (serverKey.Length != 32 || userData.Length != Native.UserData || random.Length != 88)
                throw new ArgumentOutOfRangeException(nameof(random));
            var token = new byte[Size];
            fixed (byte* t = token, k = serverKey, u = userData, r = random)
            {
                if (Native.weir_token_write(t, (nuint)token.Length, k, version, expireS, clientId, u, r) == 0)
                    throw new InvalidOperationException("weir_token_write failed");
            }
            return token;
        }
    }

    /// <summary>
    /// A client: runs the handshake with its token, then drives the connection. Not thread-safe.
    /// </summary>
    public sealed unsafe class Client : IDisposable
    {
        private void* _mem;
        private void* _client;
        private readonly Connection _connection;

        public static WeirClientConfig DefaultConfig()
        {
            WeirClientConfig cfg;
            Native.weir_client_config_default(&cfg);
            return cfg;
        }

        /// <summary>token: from Token.Write. Once this client has connected with it, it is good for no other.</summary>
        public Client(in WeirClientConfig config, ReadOnlySpan<byte> token, ulong nowUs)
        {
            WeirClientConfig cfg = config;
            nuint size = Native.weir_client_size(&cfg);
            if (size == 0) throw new ArgumentException("invalid configuration", nameof(config));
            byte* random = stackalloc byte[32];
            Rt.Random(new Span<byte>(random, 32));
            _mem = Mem.AlignedAlloc(size, 16);
            fixed (byte* t = token)
            {
                _client = Native.weir_client_init(_mem, size, &cfg, t, (nuint)token.Length, random, nowUs);
            }
            if (_client == null)
            {
                Mem.AlignedFree(_mem);
                throw new ArgumentException("weir_client_init failed", nameof(token));
            }
            _connection = new Connection(Native.weir_client_conn(_client));
        }

        /// <summary>
        /// Connects again with the same token, once the last connection or try is over (Close ends one) and
        /// Connection.Poll has given all its events. Result.Invalid before that. Connection stays the same object but
        /// starts over.
        /// </summary>
        public Result Reconnect(ulong nowUs)
        {
            ThrowIfDisposed();
            byte* random = stackalloc byte[16];
            Rt.Random(new Span<byte>(random, 16));
            return (Result)Native.weir_client_reconnect(_client, random, nowUs);
        }

        internal void* Handle
        {
            get
            {
                ThrowIfDisposed();
                return _client;
            }
        }

        /// <summary>The connection; accepts Send from the start, delivers once connected.</summary>
        public Connection Connection
        {
            get
            {
                ThrowIfDisposed();
                return _connection;
            }
        }

        public Result Receive(ReadOnlySpan<byte> datagram, ulong nowUs)
        {
            ThrowIfDisposed();
            fixed (byte* p = datagram)
            {
                return (Result)Native.weir_client_recv(_client, p, (nuint)datagram.Length, nowUs);
            }
        }

        public int Emit(Span<byte> buffer, ulong nowUs)
        {
            ThrowIfDisposed();
            fixed (byte* p = buffer)
            {
                return (int)Native.weir_client_emit(_client, p, (nuint)buffer.Length, nowUs);
            }
        }

        public ulong NextTimeoutUs
        {
            get
            {
                ThrowIfDisposed();
                return Native.weir_client_next_timeout(_client);
            }
        }

        public ClientState State
        {
            get
            {
                ThrowIfDisposed();
                return (ClientState)Native.weir_client_state(_client);
            }
        }

        public DenyReason DenyReason
        {
            get
            {
                ThrowIfDisposed();
                return (DenyReason)Native.weir_client_deny_reason(_client);
            }
        }

        public uint ServerVersion
        {
            get
            {
                ThrowIfDisposed();
                return Native.weir_client_server_version(_client);
            }
        }

        public void Close()
        {
            ThrowIfDisposed();
            Native.weir_client_close(_client);
        }

        private void ThrowIfDisposed()
        {
            if (_client == null) throw new ObjectDisposedException(nameof(Client));
        }

        public void Dispose()
        {
            if (_client == null) return;
            _connection.Dispose();
            Mem.AlignedFree(_mem);
            _mem = null;
            _client = null;
            GC.SuppressFinalize(this);
        }

        ~Client() => Dispose();
    }
}

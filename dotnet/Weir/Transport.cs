using System;
using System.Text;

namespace Weir
{
    /// <summary>Clocks, randomness and addresses of the runtime (rt/weir_rt.h).</summary>
    public static unsafe class Rt
    {
        public const int AddressMax = Native.AddrMax;

        public static ulong NowUs => Native.weir_rt_now_us();
        public static ulong WallS => Native.weir_rt_wall_s();

        public static void Random(Span<byte> output)
        {
            fixed (byte* p = output)
            {
                if (Native.weir_rt_random(p, (nuint)output.Length) != 0)
                    throw new InvalidOperationException("weir_rt_random failed");
            }
        }

        /// <summary>"host:port" or "[v6]:port", numeric only, as the opaque address bytes.</summary>
        public static byte[] ParseAddress(string text)
        {
            var utf8 = Encoding.UTF8.GetBytes(text + "\0");
            var addr = new byte[AddressMax];
            nuint n;
            fixed (byte* t = utf8, a = addr) n = Native.weir_rt_addr_parse(t, a, (nuint)addr.Length);
            if (n == 0) throw new FormatException("not a numeric host:port address");
            Array.Resize(ref addr, (int)n);
            return addr;
        }

        public static string FormatAddress(ReadOnlySpan<byte> addr)
        {
            var buf = new byte[64];
            nuint n;
            fixed (byte* a = addr, o = buf) n = Native.weir_rt_addr_format(a, (nuint)addr.Length, o, (nuint)buf.Length);
            return n == 0 ? "" : Encoding.UTF8.GetString(buf, 0, (int)n);
        }

        /// <summary>Milliseconds to wait for a core timeout; -1 when nothing is pending.</summary>
        public static int WaitMs(ulong nextTimeoutUs, ulong nowUs) => Native.weir_rt_wait_ms(nextTimeoutUs, nowUs);

        /// <summary>
        /// A self-signed certificate for a WebTransport server in development, as PEM, with
        /// the SHA-256 a client pins. False when WebTransport is not built into the library.
        /// </summary>
        public static bool SelfSignedCertificate(string commonName, out string certPem, out string keyPem, out byte[] sha256)
        {
            var cn = Encoding.UTF8.GetBytes(commonName + "\0");
            var cert = new byte[4096];
            var key = new byte[4096];
            var hash = new byte[32];
            int r;
            fixed (byte* c = cn, cp = cert, kp = key, h = hash)
                r = Native.weir_rt_wt_selfsigned(c, cp, (nuint)cert.Length, kp, (nuint)key.Length, h);
            if (r != 0)
            {
                certPem = "";
                keyPem = "";
                sha256 = Array.Empty<byte>();
                return false;
            }
            certPem = Encoding.UTF8.GetString(cert, 0, Array.IndexOf(cert, (byte)0));
            keyPem = Encoding.UTF8.GetString(key, 0, Array.IndexOf(key, (byte)0));
            sha256 = hash;
            return true;
        }
    }

    /// <summary>
    /// A transport: datagrams in and out over UDP, a TCP stream, a WebSocket or a
    /// WebTransport session. .NET has sockets as well, but without the batches, the ECN marks
    /// and the segmented sends of these. Sends and receives never block. Not thread-safe.
    /// </summary>
    public sealed unsafe class Transport : IDisposable
    {
        private void* _t;

        private Transport(void* t)
        {
            _t = t;
        }

        internal void* Handle
        {
            get
            {
                ThrowIfDisposed();
                return _t;
            }
        }

        public static WeirRtUdpConfig DefaultUdpConfig()
        {
            WeirRtUdpConfig cfg;
            Native.weir_rt_udp_config_default(&cfg);
            return cfg;
        }

        public static Transport Udp(in WeirRtUdpConfig config)
        {
            WeirRtUdpConfig cfg = config;
            void* t = Native.weir_rt_udp_open(&cfg);
            if (t == null) throw new InvalidOperationException("weir_rt_udp_open failed");
            return new Transport(t);
        }

        /// <summary>A UDP socket bound to bind ("[::]:0" for dual stack on any port).</summary>
        public static Transport Udp(string bind, uint mtu = 1200, bool ecn = true)
        {
            var cfg = DefaultUdpConfig();
            cfg.SetBindAddress(Rt.ParseAddress(bind));
            cfg.Mtu = mtu;
            cfg.Ecn = ecn ? (byte)1 : (byte)0;
            return Udp(cfg);
        }

        public static Transport TcpConnect(ReadOnlySpan<byte> addr, uint mtu = 1200)
        {
            void* t;
            fixed (byte* a = addr) t = Native.weir_rt_tcp_connect(a, (nuint)addr.Length, mtu);
            if (t == null) throw new InvalidOperationException("weir_rt_tcp_connect failed");
            return new Transport(t);
        }

        public static Transport WebSocketConnect(ReadOnlySpan<byte> addr, string host, string path, uint mtu = 1200)
        {
            var h = Encoding.UTF8.GetBytes(host + "\0");
            var p = Encoding.UTF8.GetBytes(path + "\0");
            void* t;
            fixed (byte* a = addr, hp = h, pp = p) t = Native.weir_rt_ws_connect(a, (nuint)addr.Length, hp, pp, mtu);
            if (t == null) throw new InvalidOperationException("weir_rt_ws_connect failed");
            return new Transport(t);
        }

        /// <summary>
        /// A WebTransport session to a server; certSha256 pins its certificate (32 bytes), or
        /// empty accepts any certificate, for development only. Throws when WebTransport is
        /// not built into the library.
        /// </summary>
        public static Transport WebTransportConnect(ReadOnlySpan<byte> addr, string host, string path,
                                                    ReadOnlySpan<byte> certSha256, uint mtu = 1100)
        {
            if (certSha256.Length != 0 && certSha256.Length != 32)
                throw new ArgumentException("a SHA-256 is 32 bytes", nameof(certSha256));
            var h = Encoding.UTF8.GetBytes(host + "\0");
            var p = Encoding.UTF8.GetBytes(path + "\0");
            void* t;
            fixed (byte* a = addr, hp = h, pp = p, cs = certSha256)
                t = Native.weir_rt_wt_connect(a, (nuint)addr.Length, hp, pp, certSha256.Length == 0 ? null : cs, mtu);
            if (t == null) throw new InvalidOperationException("weir_rt_wt_connect failed");
            return new Transport(t);
        }

        internal static Transport Wrap(void* t) => new Transport(t);

        public uint Mtu
        {
            get
            {
                ThrowIfDisposed();
                return Native.weir_rt_mtu(_t);
            }
        }

        /// <summary>The socket for the caller's poll loop; -1 if none.</summary>
        public int Fd
        {
            get
            {
                ThrowIfDisposed();
                return Native.weir_rt_fd(_t);
            }
        }

        public int LastError
        {
            get
            {
                ThrowIfDisposed();
                return Native.weir_rt_error(_t);
            }
        }

        public byte[] LocalAddress
        {
            get
            {
                ThrowIfDisposed();
                var addr = new byte[Rt.AddressMax];
                nuint n;
                fixed (byte* a = addr) n = Native.weir_rt_local_addr(_t, a, (nuint)addr.Length);
                Array.Resize(ref addr, (int)n);
                return addr;
            }
        }

        /// <summary>0 sent, -1 would block or failed.</summary>
        public int Send(ReadOnlySpan<byte> data, ReadOnlySpan<byte> addr, Ecn ecn = Ecn.None)
        {
            ThrowIfDisposed();
            fixed (byte* d = data, a = addr)
            {
                return Native.weir_rt_send(_t, d, (nuint)data.Length, a, (nuint)addr.Length, (uint)ecn);
            }
        }

        /// <summary>Bytes received, 0 when nothing waits, -1 on error. addr must hold AddressMax bytes.</summary>
        public int Receive(Span<byte> buffer, Span<byte> addr, out int addrLength, out Ecn ecn)
        {
            ThrowIfDisposed();
            if (addr.Length < Rt.AddressMax) throw new ArgumentOutOfRangeException(nameof(addr));
            nuint alen;
            uint e;
            int r;
            fixed (byte* b = buffer, a = addr) r = Native.weir_rt_recv(_t, b, (nuint)buffer.Length, a, &alen, &e);
            addrLength = r > 0 ? (int)alen : 0;
            ecn = (Ecn)e;
            return r;
        }

        /// <summary>TCP: 1 once connected (or failed, see LastError), 0 while connecting.</summary>
        public int TcpReady()
        {
            ThrowIfDisposed();
            return Native.weir_rt_tcp_ready(_t);
        }

        /// <summary>WebSocket: 1 open, 0 still connecting or upgrading, -1 failed.</summary>
        public int WebSocketReady()
        {
            ThrowIfDisposed();
            return Native.weir_rt_ws_ready(_t);
        }

        /// <summary>WebTransport: 1 open, 0 still connecting, -1 failed.</summary>
        public int WebTransportReady()
        {
            ThrowIfDisposed();
            return Native.weir_rt_wt_ready(_t);
        }

        /// <summary>Moves everything between this transport and a server; returns datagrams received.</summary>
        public int ServerPump(Server server, ulong nowUs, ulong wallS)
        {
            ThrowIfDisposed();
            return (int)Native.weir_rt_server_pump(server.Handle, _t, nowUs, wallS);
        }

        public int ClientPump(Client client, ReadOnlySpan<byte> serverAddr, ulong nowUs)
        {
            ThrowIfDisposed();
            fixed (byte* a = serverAddr)
            {
                return (int)Native.weir_rt_client_pump(client.Handle, _t, a, (nuint)serverAddr.Length, nowUs);
            }
        }

        private void ThrowIfDisposed()
        {
            if (_t == null) throw new ObjectDisposedException(nameof(Transport));
        }

        public void Dispose()
        {
            if (_t == null) return;
            Native.weir_rt_close(_t);
            _t = null;
            GC.SuppressFinalize(this);
        }

        ~Transport() => Dispose();
    }

    /// <summary>A TCP listener; what it accepts is a TCP stream or, upgraded, a WebSocket.</summary>
    public sealed unsafe class Listener : IDisposable
    {
        private void* _l;

        public Listener(ReadOnlySpan<byte> addr, uint mtu = 1200)
        {
            fixed (byte* a = addr) _l = Native.weir_rt_tcp_listen(a, (nuint)addr.Length, mtu);
            if (_l == null) throw new InvalidOperationException("weir_rt_tcp_listen failed");
        }

        public int Fd
        {
            get
            {
                ThrowIfDisposed();
                return Native.weir_rt_listener_fd(_l);
            }
        }

        public byte[] Address
        {
            get
            {
                ThrowIfDisposed();
                var addr = new byte[Rt.AddressMax];
                nuint n;
                fixed (byte* a = addr) n = Native.weir_rt_listener_addr(_l, a, (nuint)addr.Length);
                Array.Resize(ref addr, (int)n);
                return addr;
            }
        }

        /// <summary>The next TCP stream, or null when nobody is waiting.</summary>
        public Transport? Accept()
        {
            ThrowIfDisposed();
            void* t = Native.weir_rt_tcp_accept(_l);
            return t == null ? null : Transport.Wrap(t);
        }

        /// <summary>The next stream as a WebSocket endpoint that still has to read the upgrade.</summary>
        public Transport? AcceptWebSocket()
        {
            ThrowIfDisposed();
            void* t = Native.weir_rt_ws_accept(_l);
            return t == null ? null : Transport.Wrap(t);
        }

        private void ThrowIfDisposed()
        {
            if (_l == null) throw new ObjectDisposedException(nameof(Listener));
        }

        public void Dispose()
        {
            if (_l == null) return;
            Native.weir_rt_listener_close(_l);
            _l = null;
            GC.SuppressFinalize(this);
        }

        ~Listener() => Dispose();
    }

    /// <summary>
    /// A WebTransport listener: one UDP socket that every session it accepts shares, so
    /// dispose the sessions before it. Throws when WebTransport is not built into the library.
    /// </summary>
    public sealed unsafe class WebTransportListener : IDisposable
    {
        private void* _l;

        public WebTransportListener(ReadOnlySpan<byte> addr, string certPem, string keyPem, uint mtu = 1100)
        {
            var c = Encoding.UTF8.GetBytes(certPem + "\0");
            var k = Encoding.UTF8.GetBytes(keyPem + "\0");
            fixed (byte* a = addr, cp = c, kp = k) _l = Native.weir_rt_wt_listen(a, (nuint)addr.Length, cp, kp, mtu);
            if (_l == null) throw new InvalidOperationException("weir_rt_wt_listen failed");
        }

        public int Fd
        {
            get
            {
                ThrowIfDisposed();
                return Native.weir_rt_wt_listener_fd(_l);
            }
        }

        public byte[] Address
        {
            get
            {
                ThrowIfDisposed();
                var addr = new byte[Rt.AddressMax];
                nuint n;
                fixed (byte* a = addr) n = Native.weir_rt_wt_listener_addr(_l, a, (nuint)addr.Length);
                Array.Resize(ref addr, (int)n);
                return addr;
            }
        }

        /// <summary>The next open session, or null while none is; also drives the handshakes.</summary>
        public Transport? Accept()
        {
            ThrowIfDisposed();
            void* t = Native.weir_rt_wt_accept(_l);
            return t == null ? null : Transport.Wrap(t);
        }

        private void ThrowIfDisposed()
        {
            if (_l == null) throw new ObjectDisposedException(nameof(WebTransportListener));
        }

        public void Dispose()
        {
            if (_l == null) return;
            Native.weir_rt_wt_listener_close(_l);
            _l = null;
            GC.SuppressFinalize(this);
        }

        ~WebTransportListener() => Dispose();
    }

    /// <summary>A pcap-ng capture being written: datagrams with real addresses, keys in a local block.</summary>
    public sealed unsafe class Capture : IDisposable
    {
        private void* _p;

        public Capture(string path, string comment = "")
        {
            var pb = Encoding.UTF8.GetBytes(path + "\0");
            var cb = Encoding.UTF8.GetBytes(comment + "\0");
            fixed (byte* pp = pb, cp = cb) _p = Native.weir_pcap_open(pp, cp);
            if (_p == null) throw new InvalidOperationException("weir_pcap_open failed");
        }

        public bool Write(ulong nowUs, ReadOnlySpan<byte> datagram, ReadOnlySpan<byte> src, ReadOnlySpan<byte> dst)
        {
            ThrowIfDisposed();
            fixed (byte* d = datagram, s = src, t = dst)
            {
                return Native.weir_pcap_write(_p, nowUs, d, (nuint)datagram.Length, s, (nuint)src.Length, t,
                                              (nuint)dst.Length) == 0;
            }
        }

        public bool Keys(ReadOnlySpan<byte> sendKey, ReadOnlySpan<byte> recvKey)
        {
            ThrowIfDisposed();
            if (sendKey.Length != 32 || recvKey.Length != 32) throw new ArgumentOutOfRangeException(nameof(sendKey));
            fixed (byte* s = sendKey, r = recvKey) return Native.weir_pcap_keys(_p, s, r) == 0;
        }

        private void ThrowIfDisposed()
        {
            if (_p == null) throw new ObjectDisposedException(nameof(Capture));
        }

        public void Dispose()
        {
            if (_p == null) return;
            Native.weir_pcap_close(_p);
            _p = null;
            GC.SuppressFinalize(this);
        }

        ~Capture() => Dispose();
    }

    /// <summary>A capture being read: datagrams one by one, or replayed into a connection.</summary>
    public sealed unsafe class CaptureReader : IDisposable
    {
        private void* _r;

        public CaptureReader(string path)
        {
            var pb = Encoding.UTF8.GetBytes(path + "\0");
            fixed (byte* pp = pb) _r = Native.weir_pcap_open_read(pp);
            if (_r == null) throw new InvalidOperationException("weir_pcap_open_read failed");
        }

        /// <summary>The next datagram into buffer; false at the end. src and dst must hold AddressMax bytes.</summary>
        public bool Next(out ulong timestampUs, Span<byte> buffer, out int length, Span<byte> src, out int srcLength,
                         Span<byte> dst, out int dstLength)
        {
            ThrowIfDisposed();
            if (src.Length < Rt.AddressMax || dst.Length < Rt.AddressMax) throw new ArgumentOutOfRangeException(nameof(src));
            ulong ts;
            nuint len, sl, dl;
            int r;
            fixed (byte* b = buffer, s = src, d = dst)
            {
                r = Native.weir_pcap_next(_r, &ts, b, (nuint)buffer.Length, &len, s, &sl, d, &dl);
            }
            timestampUs = ts;
            length = r == 1 ? (int)len : 0;
            srcLength = r == 1 ? (int)sl : 0;
            dstLength = r == 1 ? (int)dl : 0;
            return r == 1;
        }

        /// <summary>The keys block, once it was passed.</summary>
        public bool Keys(Span<byte> sendKey, Span<byte> recvKey)
        {
            ThrowIfDisposed();
            if (sendKey.Length != 32 || recvKey.Length != 32) throw new ArgumentOutOfRangeException(nameof(sendKey));
            fixed (byte* s = sendKey, r = recvKey) return Native.weir_pcap_reader_keys(_r, s, r) == 1;
        }

        /// <summary>Feeds every datagram addressed to `to` into the connection at its recorded time.</summary>
        public int Replay(Connection connection, ReadOnlySpan<byte> to, out int accepted)
        {
            ThrowIfDisposed();
            nuint acc;
            nuint n;
            fixed (byte* t = to) n = Native.weir_pcap_replay(_r, connection.Handle, t, (nuint)to.Length, &acc);
            accepted = (int)acc;
            return (int)n;
        }

        private void ThrowIfDisposed()
        {
            if (_r == null) throw new ObjectDisposedException(nameof(CaptureReader));
        }

        public void Dispose()
        {
            if (_r == null) return;
            Native.weir_pcap_close_read(_r);
            _r = null;
            GC.SuppressFinalize(this);
        }

        ~CaptureReader() => Dispose();
    }
}

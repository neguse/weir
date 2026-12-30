using System;
using System.Reflection;
using System.Runtime.InteropServices;

namespace Weir
{
    /// <summary>
    /// One Weir connection. The native state lives in memory this object owns; nothing is
    /// allocated after construction. Events are polled into a native array and exposed as a
    /// span, so a frame costs a handful of native calls regardless of message count.
    /// Not thread-safe: drive each connection from one thread at a time.
    /// </summary>
    public sealed unsafe class Connection : IDisposable
    {
        private void* _mem;
        private void* _conn;
        private WeirEvent* _events;
        private readonly int _eventCapacity;
        private readonly byte* _recvBase;

    #if !UNITY_5_3_OR_NEWER
        static Connection()
        {
            NativeLibrary.SetDllImportResolver(typeof(Connection).Assembly, Resolve);
        }

        /// <summary>Honors WEIR_NATIVE_LIB so tests can point at a build directory.</summary>
        private static IntPtr Resolve(string name, Assembly assembly, DllImportSearchPath? path)
        {
            if (name != Native.Lib) return IntPtr.Zero;
            var explicitPath = Environment.GetEnvironmentVariable("WEIR_NATIVE_LIB");
            return string.IsNullOrEmpty(explicitPath) ? IntPtr.Zero : NativeLibrary.Load(explicitPath);
        }
    #endif

        public static WeirConfig DefaultConfig()
        {
            WeirConfig cfg;
            Native.weir_config_default(&cfg);
            return cfg;
        }

        public Connection(in WeirConfig config, ulong nowUs)
        {
            WeirConfig cfg = config;
            nuint size = Native.weir_conn_size(&cfg);
            if (size == 0) throw new ArgumentException("invalid configuration", nameof(config));
            _mem = Mem.AlignedAlloc(size, 16);
            _conn = Native.weir_conn_init(_mem, size, &cfg, nowUs);
            if (_conn == null)
            {
                Mem.AlignedFree(_mem);
                throw new ArgumentException("weir_conn_init failed", nameof(config));
            }
            _eventCapacity = checked((int)Native.weir_event_capacity(_conn));
            _events = (WeirEvent*)Mem.Alloc((nuint)_eventCapacity * (nuint)sizeof(WeirEvent));
            _recvBase = Native.weir_recv_base(_conn);
        }

        /// <summary>A view of a connection owned by a Client or Server; its memory stays theirs.</summary>
        internal Connection(void* conn)
        {
            _mem = null;
            _conn = conn;
            _eventCapacity = checked((int)Native.weir_event_capacity(_conn));
            _events = (WeirEvent*)Mem.Alloc((nuint)_eventCapacity * (nuint)sizeof(WeirEvent));
            _recvBase = Native.weir_recv_base(_conn);
        }

        internal void* Handle
        {
            get
            {
                ThrowIfDisposed();
                return _conn;
            }
        }

        /// <summary>Tells the peer the connection is over; after three CLOSE datagrams it sends nothing.</summary>
        public void Close()
        {
            ThrowIfDisposed();
            Native.weir_conn_close(_conn);
        }

        /// <summary>After the process slept: timers restart from now and a keepalive goes out at once.</summary>
        public void Resume(ulong nowUs)
        {
            ThrowIfDisposed();
            Native.weir_conn_resume(_conn, nowUs);
        }

        /// <summary>Moves both directions to the next keys; NoSpace while the previous rotation is unconfirmed.</summary>
        public Result RotateKeys()
        {
            ThrowIfDisposed();
            return (Result)Native.weir_conn_rotate_keys(_conn);
        }

        /// <summary>The keys in use, 32 bytes each, for Capture.Keys. A client has them once it is connected.</summary>
        public void Keys(Span<byte> sendKey, Span<byte> recvKey)
        {
            ThrowIfDisposed();
            if (sendKey.Length != 32 || recvKey.Length != 32) throw new ArgumentOutOfRangeException(nameof(sendKey));
            fixed (byte* s = sendKey, r = recvKey) Native.weir_conn_keys(_conn, s, r);
        }

        public Result Send(in WeirMsg msg, ReadOnlySpan<byte> data)
        {
            ThrowIfDisposed();
            WeirMsg m = msg;
            fixed (byte* p = data)
            {
                return (Result)Native.weir_send(_conn, &m, p, (nuint)data.Length);
            }
        }

        /// <summary>Sends on lane 0 with no slot or deadline.</summary>
        public Result Send(DeliveryMode mode, ReadOnlySpan<byte> data, ulong tag = 0)
        {
            var m = new WeirMsg { Mode = mode, Tag = tag };
            return Send(in m, data);
        }

        public Result Receive(ReadOnlySpan<byte> datagram, ulong nowUs)
        {
            ThrowIfDisposed();
            fixed (byte* p = datagram)
            {
                return (Result)Native.weir_recv(_conn, p, (nuint)datagram.Length, nowUs);
            }
        }

        /// <summary>Receive with the datagram's ECN codepoint; CE marks reach the peer's rate control.</summary>
        public Result Receive(ReadOnlySpan<byte> datagram, ulong nowUs, Ecn ecn)
        {
            ThrowIfDisposed();
            fixed (byte* p = datagram)
            {
                return (Result)Native.weir_recv_ecn(_conn, p, (nuint)datagram.Length, nowUs, (uint)ecn);
            }
        }

        /// <summary>
        /// Payload bytes that may be sent now in messages like msg of length bytes each: safe, and probe on top.
        /// Ask before each message and send it if the sum covers it; Send takes it then.
        /// </summary>
        public WeirBudget Budget(ulong nowUs, in WeirMsg msg, int length)
        {
            ThrowIfDisposed();
            WeirMsg m = msg;
            WeirBudget b;
            Native.weir_budget_get(_conn, nowUs, &m, checked((nuint)length), &b);
            return b;
        }

        public WeirSignals Signals
        {
            get
            {
                ThrowIfDisposed();
                WeirSignals s;
                Native.weir_signals_get(_conn, &s);
                return s;
            }
        }

        /// <summary>Both 0 restore the configured bounds; max 0 means no ceiling.</summary>
        public void SetRateBounds(ulong minBps, ulong maxBps)
        {
            ThrowIfDisposed();
            Native.weir_set_rate_bounds(_conn, minBps, maxBps);
        }

        /// <summary>Asks for padding to go out, paced like data, to use the probe budget.</summary>
        public Result Probe(uint bytes)
        {
            ThrowIfDisposed();
            return (Result)Native.weir_probe(_conn, bytes);
        }

        /// <summary>
        /// Installs a trace hook, a static method; it runs inside native calls and must not call back in. On .NET pass
        /// the address of one marked [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]. The class
        /// library of Unity has no such attribute: mark it [AOT.MonoPInvokeCallback] there, and pass what
        /// Marshal.GetFunctionPointerForDelegate gives for a delegate to it that you keep.
        /// </summary>
        public void SetTrace(delegate* unmanaged[Cdecl]<void*, uint, ulong, ulong, ulong, void> fn, void* ctx)
        {
            ThrowIfDisposed();
            Native.weir_conn_set_trace(_conn, (void*)fn, ctx);
        }

        /// <summary>Builds the next datagram into buffer. Returns 0 when there is nothing to send. An empty buffer is for
        /// when there is no room to send: only the timers run, and NextTimeoutUs says when to look again.</summary>
        public int Emit(Span<byte> buffer, ulong nowUs)
        {
            ThrowIfDisposed();
            fixed (byte* p = buffer)
            {
                return (int)Native.weir_emit(_conn, p, (nuint)buffer.Length, nowUs);
            }
        }

        /// <summary>When to call Emit next: 0 for now, ulong.MaxValue when idle.</summary>
        public ulong NextTimeoutUs
        {
            get
            {
                ThrowIfDisposed();
                return Native.weir_next_timeout(_conn);
            }
        }

        /// <summary>
        /// Drains pending events. The span and every message payload from the previous
        /// Poll are invalid once this is called again.
        /// </summary>
        public ReadOnlySpan<WeirEvent> Poll()
        {
            ThrowIfDisposed();
            nuint n = Native.weir_poll(_conn, _events, (nuint)_eventCapacity);
            return new ReadOnlySpan<WeirEvent>(_events, (int)n);
        }

        /// <summary>Payload of a Message event, valid until the next Poll.</summary>
        public ReadOnlySpan<byte> Payload(in WeirEvent e)
        {
            ThrowIfDisposed();
            if (e.Type != EventType.Message) throw new ArgumentException("not a message event", nameof(e));
            return new ReadOnlySpan<byte>(_recvBase + e.Offset, (int)e.Length);
        }

        public WeirStats Stats
        {
            get
            {
                ThrowIfDisposed();
                WeirStats s;
                Native.weir_stats_get(_conn, &s);
                return s;
            }
        }

        private void ThrowIfDisposed()
        {
            if (_conn == null) throw new ObjectDisposedException(nameof(Connection));
        }

        public void Dispose()
        {
            if (_conn == null) return;
            Mem.Free(_events);
            if (_mem != null) Mem.AlignedFree(_mem);
            _events = null;
            _mem = null;
            _conn = null;
            GC.SuppressFinalize(this);
        }

        ~Connection() => Dispose();
    }
}

using System;
using System.Runtime.InteropServices;

namespace Weir
{
    /// <summary>
    /// Priority accumulator for replication (one per receiver): opaque ids with a priority
    /// that accumulates each tick and a cost estimate; Pick returns the most overdue ids that
    /// fit a byte budget. What an id means and what goes on the wire is the application's.
    /// </summary>
    public sealed unsafe class Sync : IDisposable
    {
        private void* _mem;
        private void* _sync;

        public Sync(uint maxEntities)
        {
            WeirSyncConfig cfg;
            Native.weir_sync_config_default(&cfg);
            cfg.MaxEntities = maxEntities;
            nuint size = Native.weir_sync_size(&cfg);
            if (size == 0) throw new ArgumentOutOfRangeException(nameof(maxEntities));
            _mem = Mem.AlignedAlloc(size, 16);
            _sync = Native.weir_sync_init(_mem, size, &cfg);
            if (_sync == null)
            {
                Mem.AlignedFree(_mem);
                throw new InvalidOperationException("weir_sync_init failed");
            }
        }

        public Result Set(ulong id, uint priority, uint cost)
        {
            ThrowIfDisposed();
            return (Result)Native.weir_sync_set(_sync, id, priority, cost);
        }

        public Result Remove(ulong id)
        {
            ThrowIfDisposed();
            return (Result)Native.weir_sync_remove(_sync, id);
        }

        public uint Count
        {
            get
            {
                ThrowIfDisposed();
                return Native.weir_sync_count(_sync);
            }
        }

        /// <summary>One tick: accumulates, then fills ids with the picks that fit budgetBytes.</summary>
        public int Pick(ulong nowUs, uint budgetBytes, Span<ulong> ids)
        {
            ThrowIfDisposed();
            fixed (ulong* p = ids)
            {
                return (int)Native.weir_sync_pick(_sync, nowUs, budgetBytes, p, (nuint)ids.Length);
            }
        }

        public ulong LastSent(ulong id)
        {
            ThrowIfDisposed();
            return Native.weir_sync_last_sent(_sync, id);
        }

        public ulong Accumulated(ulong id)
        {
            ThrowIfDisposed();
            return Native.weir_sync_accumulated(_sync, id);
        }

        private void ThrowIfDisposed()
        {
            if (_sync == null) throw new ObjectDisposedException(nameof(Sync));
        }

        public void Dispose()
        {
            if (_sync == null) return;
            Mem.AlignedFree(_mem);
            _mem = null;
            _sync = null;
            GC.SuppressFinalize(this);
        }

        ~Sync() => Dispose();
    }
}

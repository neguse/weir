using System.Runtime.InteropServices;

namespace Weir;

/// <summary>Mirror of weir_config in ffi/weir.h. Blittable.</summary>
[StructLayout(LayoutKind.Sequential)]
public unsafe struct WeirConfig
{
    public fixed byte LocalCid[8];
    public fixed byte RemoteCid[8];
    public byte LocalCidLen;
    public byte RemoteCidLen;
    public fixed byte SendKey[32];
    public fixed byte RecvKey[32];
    public ushort Mtu;
    public uint SendBytes;
    public uint RecvBytes;
    public uint MaxMessages;
    public uint ReliableWindow;
    public uint LaneCount;
    public fixed byte LanePriority[16];
    public fixed byte LaneWeight[16];
    public uint MaxSlots;
    public uint MaxChunks;
    public uint MaxSentPackets;
    public uint MaxSentRefs;
    public uint MaxRecvMessages;
    public uint InitialRttUs;
    public uint MaxAckDelayUs;
    public uint GranularityUs;
    public uint PacketThreshold;
    public uint TimeThresholdNum;
    public uint PtoBackoffMax;
    public uint PeerTimeoutUs;

    /// <summary>Connection id expected on datagrams we receive (0 to 8 bytes).</summary>
    public void SetLocalCid(ReadOnlySpan<byte> cid)
    {
        if (cid.Length > 8) throw new ArgumentOutOfRangeException(nameof(cid));
        fixed (byte* p = LocalCid) cid.CopyTo(new Span<byte>(p, 8));
        LocalCidLen = (byte)cid.Length;
    }

    /// <summary>Connection id written on datagrams we send (0 to 8 bytes).</summary>
    public void SetRemoteCid(ReadOnlySpan<byte> cid)
    {
        if (cid.Length > 8) throw new ArgumentOutOfRangeException(nameof(cid));
        fixed (byte* p = RemoteCid) cid.CopyTo(new Span<byte>(p, 8));
        RemoteCidLen = (byte)cid.Length;
    }

    /// <summary>Priority (lower first) and weight (share among equal priorities) of one lane.</summary>
    public void SetLane(int lane, byte priority, byte weight)
    {
        if (lane < 0 || lane >= 16) throw new ArgumentOutOfRangeException(nameof(lane));
        fixed (byte* p = LanePriority) p[lane] = priority;
        fixed (byte* w = LaneWeight) w[lane] = weight;
    }

    /// <summary>AEAD keys (32 bytes each): send_key seals what we send, recv_key opens what we receive.</summary>
    public void SetKeys(ReadOnlySpan<byte> sendKey, ReadOnlySpan<byte> recvKey)
    {
        if (sendKey.Length != 32 || recvKey.Length != 32) throw new ArgumentOutOfRangeException(nameof(sendKey));
        fixed (byte* p = SendKey) sendKey.CopyTo(new Span<byte>(p, 32));
        fixed (byte* p = RecvKey) recvKey.CopyTo(new Span<byte>(p, 32));
    }
}

/// <summary>Mirror of weir_event. Blittable.</summary>
[StructLayout(LayoutKind.Sequential)]
public struct WeirEvent
{
    public EventType Type;
    public DeliveryMode Mode;
    public uint Lane;
    public uint Offset;
    public uint Length;
    public uint Reserved;
    public ulong Tag;
}

/// <summary>Mirror of weir_msg: how to send one message. Blittable.</summary>
[StructLayout(LayoutKind.Sequential)]
public struct WeirMsg
{
    public ulong Tag;
    /// <summary>Unreliable only. 0: none; otherwise the message expires unsent if not on the wire by then.</summary>
    public ulong DeadlineUs;
    public uint Lane;
    public DeliveryMode Mode;
    /// <summary>Unreliable only. 0: none; 1..MaxSlots: a latest-value channel per lane.</summary>
    public uint Slot;
    public uint Reserved;
}

/// <summary>Mirror of weir_stats. Blittable.</summary>
[StructLayout(LayoutKind.Sequential)]
public struct WeirStats
{
    public ulong PacketsSent;
    public ulong PacketsAcked;
    public ulong PacketsLost;
    public ulong PacketsLostSpurious;
    public ulong PacketsReceived;
    public ulong PacketsDropped;
    public ulong PacketsRefused;
    public ulong BytesSent;
    public ulong PayloadBytesSent;
    public ulong BytesReceived;
    public ulong MessagesSent;
    public ulong MessagesDelivered;
    public ulong SmoothedRttUs;
    public ulong RttVarUs;
    public ulong MinRttUs;
    public ulong LatestRttUs;
    public uint PtoCount;
    public uint QueuedBytes;
}

public enum DeliveryMode : uint
{
    Unreliable = 0,
    UnreliableSequenced = 1,
    ReliableUnordered = 2,
    ReliableOrdered = 3,
}

public enum EventType : uint
{
    Message = 1,
    Acked = 2,
    Lost = 3,
    Timeout = 4,
    Expired = 5,
}

public enum Result
{
    Ok = 0,
    Invalid = -1,
    TooBig = -2,
    NoSpace = -3,
    Dropped = -4,
    Closed = -5,
}

internal static unsafe partial class Native
{
    public const string Lib = "weir";

    [LibraryImport(Lib)]
    public static partial void weir_config_default(WeirConfig* cfg);

    [LibraryImport(Lib)]
    public static partial nuint weir_conn_size(WeirConfig* cfg);

    [LibraryImport(Lib)]
    public static partial void* weir_conn_init(void* mem, nuint memLen, WeirConfig* cfg, ulong nowUs);

    [LibraryImport(Lib)]
    public static partial int weir_send(void* c, WeirMsg* m, byte* data, nuint len);

    [LibraryImport(Lib)]
    public static partial int weir_recv(void* c, byte* datagram, nuint len, ulong nowUs);

    [LibraryImport(Lib)]
    public static partial nuint weir_emit(void* c, byte* output, nuint cap, ulong nowUs);

    [LibraryImport(Lib)]
    public static partial ulong weir_next_timeout(void* c);

    [LibraryImport(Lib)]
    public static partial nuint weir_poll(void* c, WeirEvent* output, nuint cap);

    [LibraryImport(Lib)]
    public static partial nuint weir_event_capacity(void* c);

    [LibraryImport(Lib)]
    public static partial byte* weir_recv_base(void* c);

    [LibraryImport(Lib)]
    public static partial void weir_stats_get(void* c, WeirStats* output);
}

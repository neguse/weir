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
    public ushort MaxMtu;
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
    public uint KeepaliveUs;
    public uint KeepaliveMaxUs;
    public ulong InitialRateBps;
    public ulong MinRateBps;
    public ulong MaxRateBps;
    public uint RateFallUs;
    public uint RateRiseUs;
    public uint PacingQuantumUs;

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
    public ulong PacketsCe;
    public ulong BytesSent;
    public ulong PayloadBytesSent;
    public ulong RetransmitBytesSent;
    public ulong HeaderBytesSent;
    public ulong AckBytesSent;
    public ulong PingBytesSent;
    public ulong PaddingBytesSent;
    public ulong BytesReceived;
    public ulong MessagesSent;
    public ulong MessagesDelivered;
    public ulong SmoothedRttUs;
    public ulong RttVarUs;
    public ulong MinRttUs;
    public ulong LatestRttUs;
    public uint PtoCount;
    public uint QueuedBytes;
    public uint KeepaliveIntervalUs;
    public uint Rebinds;
    public uint MtuInUse;
    public uint MtuProbes;
}

/// <summary>Mirror of weir_budget: payload bytes the application may send now.</summary>
[StructLayout(LayoutKind.Sequential)]
public struct WeirBudget
{
    public uint SafeBytes;
    public uint ProbeBytes;
}

/// <summary>Mirror of weir_signals. Rates are bits per second.</summary>
[StructLayout(LayoutKind.Sequential)]
public struct WeirSignals
{
    public ulong RttUs;
    public ulong MinRttUs;
    public ulong QueueDelayUs;
    public ulong JitterUs;
    public ulong OneWayUs;
    public long TrendUsPerS;
    public ulong RateEstBps;
    public ulong RateSafeBps;
    public ulong RateProbeBps;
    public uint LossPermille;
    public uint EcnCePermille;
    public uint QueuedBytes;
    public uint UnsentBytes;
    public uint AppLimited;
    public uint AtMax;
}

public enum Ecn : uint
{
    None = 0,
    Ect1 = 1,
    Ect0 = 2,
    Ce = 3,
}

public enum TraceKind : uint
{
    Sent = 1,
    Received = 2,
    Acked = 3,
    Lost = 4,
    Dropped = 5,
    Rate = 6,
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
    Closed = 6,
}

public enum ClientState : uint
{
    Connecting = 0,
    Connected = 1,
    Denied = 2,
    Failed = 3,
    Closed = 4,
}

public enum DenyReason : uint
{
    None = 0,
    Version = 1,
    Full = 2,
    Token = 3,
}

public enum ServerEventType : uint
{
    Connected = 1,
    Disconnected = 2,
}

public enum DisconnectReason : uint
{
    None = 0,
    Timeout = 1,
    Closed = 2,
    Local = 3,
    Replaced = 4,
}

/// <summary>Mirror of weir_client_config. Blittable.</summary>
[StructLayout(LayoutKind.Sequential)]
public struct WeirClientConfig
{
    public WeirConfig Conn;
    public uint Version;
    public uint HandshakeTimeoutUs;
    public uint RetryIntervalUs;
}

/// <summary>Mirror of weir_server_config. Blittable.</summary>
[StructLayout(LayoutKind.Sequential)]
public unsafe struct WeirServerConfig
{
    public WeirConfig Conn;
    public uint Version;
    public uint MaxClients;
    public fixed byte ServerKey[32];
    public uint HandshakeTimeoutUs;
    public uint ResumeLifetimeS;
    public uint RequestsPerSecond;
    public uint RebindIntervalUs;

    public void SetServerKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != 32) throw new ArgumentOutOfRangeException(nameof(key));
        fixed (byte* p = ServerKey) key.CopyTo(new Span<byte>(p, 32));
    }
}

/// <summary>Mirror of weir_sync_config. Blittable.</summary>
[StructLayout(LayoutKind.Sequential)]
public struct WeirSyncConfig
{
    public uint MaxEntities;
}

/// <summary>Mirror of weir_server_event. Blittable.</summary>
[StructLayout(LayoutKind.Sequential)]
public struct WeirServerEvent
{
    public ServerEventType Type;
    public uint Client;
    public ulong ClientId;
    public DisconnectReason Reason;
    public uint Reserved;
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

    [LibraryImport(Lib)]
    public static partial void weir_conn_close(void* c);

    [LibraryImport(Lib)]
    public static partial void weir_conn_resume(void* c, ulong nowUs);

    [LibraryImport(Lib)]
    public static partial int weir_recv_ecn(void* c, byte* datagram, nuint len, ulong nowUs, uint ecn);

    [LibraryImport(Lib)]
    public static partial void weir_budget_get(void* c, ulong nowUs, WeirBudget* output);

    [LibraryImport(Lib)]
    public static partial void weir_signals_get(void* c, WeirSignals* output);

    [LibraryImport(Lib)]
    public static partial void weir_set_rate_bounds(void* c, ulong minBps, ulong maxBps);

    [LibraryImport(Lib)]
    public static partial int weir_probe(void* c, uint bytes);

    [LibraryImport(Lib)]
    public static partial void weir_conn_set_trace(void* c, delegate* unmanaged[Cdecl]<void*, uint, ulong, ulong, ulong, void> fn,
                                                   void* ctx);

    public const int TokenSize = 265;
    public const int AddrMax = 32;
    public const int UserData = 64;

    [LibraryImport(Lib)]
    public static partial nuint weir_token_write(byte* output, nuint cap, byte* serverKey, uint version, ulong expireS,
                                                 ulong clientId, byte* userData, byte* random);

    [LibraryImport(Lib)]
    public static partial void weir_client_config_default(WeirClientConfig* cfg);

    [LibraryImport(Lib)]
    public static partial nuint weir_client_size(WeirClientConfig* cfg);

    [LibraryImport(Lib)]
    public static partial void* weir_client_init(void* mem, nuint memLen, WeirClientConfig* cfg, byte* token,
                                                 nuint tokenLen, ulong nowUs);

    [LibraryImport(Lib)]
    public static partial int weir_client_recv(void* cl, byte* datagram, nuint len, ulong nowUs);

    [LibraryImport(Lib)]
    public static partial nuint weir_client_emit(void* cl, byte* output, nuint cap, ulong nowUs);

    [LibraryImport(Lib)]
    public static partial ulong weir_client_next_timeout(void* cl);

    [LibraryImport(Lib)]
    public static partial uint weir_client_state(void* cl);

    [LibraryImport(Lib)]
    public static partial uint weir_client_deny_reason(void* cl);

    [LibraryImport(Lib)]
    public static partial uint weir_client_server_version(void* cl);

    [LibraryImport(Lib)]
    public static partial void* weir_client_conn(void* cl);

    [LibraryImport(Lib)]
    public static partial nuint weir_client_resume_token(void* cl, byte* output, nuint cap);

    [LibraryImport(Lib)]
    public static partial void weir_client_close(void* cl);

    [LibraryImport(Lib)]
    public static partial void weir_server_config_default(WeirServerConfig* cfg);

    [LibraryImport(Lib)]
    public static partial nuint weir_server_size(WeirServerConfig* cfg);

    [LibraryImport(Lib)]
    public static partial void* weir_server_init(void* mem, nuint memLen, WeirServerConfig* cfg, byte* seed, ulong nowUs);

    [LibraryImport(Lib)]
    public static partial int weir_server_recv(void* sv, byte* datagram, nuint len, byte* addr, nuint addrLen,
                                               ulong nowUs, ulong wallS, byte* reply, nuint replyCap, nuint* replyLen);

    [LibraryImport(Lib)]
    public static partial nuint weir_server_emit(void* sv, byte* output, nuint cap, byte* addr, nuint* addrLen,
                                                 uint* client, ulong nowUs);

    [LibraryImport(Lib)]
    public static partial ulong weir_server_next_timeout(void* sv);

    [LibraryImport(Lib)]
    public static partial nuint weir_server_poll(void* sv, WeirServerEvent* output, nuint cap);

    [LibraryImport(Lib)]
    public static partial void* weir_server_conn(void* sv, uint client);

    [LibraryImport(Lib)]
    public static partial byte* weir_server_user_data(void* sv, uint client);

    [LibraryImport(Lib)]
    public static partial ulong weir_server_client_id(void* sv, uint client);

    [LibraryImport(Lib)]
    public static partial byte* weir_server_client_addr(void* sv, uint client, nuint* addrLen);

    [LibraryImport(Lib)]
    public static partial void weir_server_disconnect(void* sv, uint client);

    [LibraryImport(Lib)]
    public static partial void weir_server_release(void* sv, uint client);

    [LibraryImport(Lib)]
    public static partial uint weir_server_max_clients(void* sv);

    [LibraryImport(Lib)]
    public static partial void weir_sync_config_default(WeirSyncConfig* cfg);

    [LibraryImport(Lib)]
    public static partial nuint weir_sync_size(WeirSyncConfig* cfg);

    [LibraryImport(Lib)]
    public static partial void* weir_sync_init(void* mem, nuint memLen, WeirSyncConfig* cfg);

    [LibraryImport(Lib)]
    public static partial int weir_sync_set(void* s, ulong id, uint priority, uint cost);

    [LibraryImport(Lib)]
    public static partial int weir_sync_remove(void* s, ulong id);

    [LibraryImport(Lib)]
    public static partial uint weir_sync_count(void* s);

    [LibraryImport(Lib)]
    public static partial nuint weir_sync_pick(void* s, ulong nowUs, uint budgetBytes, ulong* ids, nuint cap);

    [LibraryImport(Lib)]
    public static partial ulong weir_sync_last_sent(void* s, ulong id);

    [LibraryImport(Lib)]
    public static partial ulong weir_sync_accumulated(void* s, ulong id);
}

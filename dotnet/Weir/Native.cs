using System;
using System.Runtime.InteropServices;

namespace Weir
{
    // Structs and enums mirroring ffi/weir.h; the imports are in NativeImports.cs (generated).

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
        public fixed uint LaneTimeoutUs[16];
        public uint MaxSlots;
        public uint InitialPeerCredit;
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
        public uint KeyUpdatePackets;
        public uint SendAggregateUs;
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

        /// <summary>Priority (lower first), weight (share among equal priorities) and silence limit of one lane.</summary>
        public void SetLane(int lane, byte priority, byte weight, uint timeoutUs = 0)
        {
            if (lane < 0 || lane >= 16) throw new ArgumentOutOfRangeException(nameof(lane));
            fixed (byte* p = LanePriority) p[lane] = priority;
            fixed (byte* w = LaneWeight) w[lane] = weight;
            fixed (uint* t = LaneTimeoutUs) t[lane] = timeoutUs;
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
        public uint KeyUpdates;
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
        public uint FlowBlocked;
        public ulong CreditBytes;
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

    /// <summary>Mirror of weir_rt_udp_config. Blittable.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public unsafe struct WeirRtUdpConfig
    {
        public fixed byte BindAddr[32];
        public byte BindLen;
        public byte Dscp;
        public byte Ecn;
        public byte Gso;
        public uint Mtu;
        public uint RecvBuffer;
        public uint SendBuffer;

        public void SetBindAddress(ReadOnlySpan<byte> addr)
        {
            if (addr.Length > 32) throw new ArgumentOutOfRangeException(nameof(addr));
            fixed (byte* p = BindAddr) addr.CopyTo(new Span<byte>(p, 32));
            BindLen = (byte)addr.Length;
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
}

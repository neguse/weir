// Loopback test of the C# wrapper: two connections exchange datagrams directly through
// a deterministic drop pattern; reliable ordered messages must all arrive in order and
// every tagged unreliable message must be reported acked or lost exactly once.
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Weir;

const int Mtu = 1200;
const int Ordered = 500;
const int Unreliable = 300;
int failures = 0;

void Check(bool cond, string what)
{
    if (!cond)
    {
        failures++;
        Console.Error.WriteLine($"CHECK failed: {what}");
    }
}

static WeirConfig ConfigFor(byte who)
{
    var cfg = Connection.DefaultConfig();
    cfg.Mtu = Mtu;
    var local = new byte[8];
    var remote = new byte[8];
    Array.Fill(local, who);
    Array.Fill(remote, (byte)(who ^ 1));
    cfg.SetLocalCid(local);
    cfg.SetRemoteCid(remote);
    var sendKey = new byte[32];
    var recvKey = new byte[32];
    Array.Fill(sendKey, who);
    Array.Fill(recvKey, (byte)(who ^ 1));
    cfg.SetKeys(sendKey, recvKey);
    cfg.LaneCount = 2;
    cfg.SetLane(1, priority: 1, weight: 1);
    cfg.MaxSlots = 1;
    return cfg;
}

static int Length(int idx) => 4 + (int)(((uint)idx * 2654435761u) >> 20) % 3000;

static byte[] Message(int idx)
{
    var m = new byte[Length(idx)];
    BitConverter.TryWriteBytes(m, idx);
    for (int i = 4; i < m.Length; i++) m[i] = (byte)(idx * 31 + i * 7);
    return m;
}

ulong now = 1_000_000;
using var a = new Connection(ConfigFor(0xA0), now);
using var b = new Connection(ConfigFor(0xA1), now);
var buffer = new byte[Mtu];
int dropCounter = 0;
int sentOrdered = 0, sentUnreliable = 0, nextExpected = 0, resolved = 0;
var resolvedTags = new bool[Unreliable];

void Pump(Connection from, Connection to)
{
    int n;
    while ((n = from.Emit(buffer, now)) > 0)
    {
        if (++dropCounter % 4 == 0) continue; // every fourth datagram vanishes
        var r = to.Receive(buffer.AsSpan(0, n), now);
        Check(r == Result.Ok, $"receive returned {r}");
    }
}

for (int tick = 0; tick < 60_000 && !(nextExpected == Ordered && resolved == Unreliable); tick++)
{
    now += 1000;
    for (int k = 0; k < 2 && sentOrdered < Ordered; k++)
    {
        if (a.Send(DeliveryMode.ReliableOrdered, Message(sentOrdered), (ulong)sentOrdered) != Result.Ok) break;
        sentOrdered++;
    }
    if (sentUnreliable < Unreliable &&
        a.Send(new WeirMsg { Mode = DeliveryMode.Unreliable, Tag = (ulong)sentUnreliable, Lane = 1, Slot = 1 },
               new byte[50]) == Result.Ok)
        sentUnreliable++;

    Pump(a, b);
    Pump(b, a);

    foreach (ref readonly var e in b.Poll())
    {
        if (e.Type != EventType.Message) continue;
        var payload = b.Payload(e);
        if (e.Mode == DeliveryMode.ReliableOrdered)
        {
            int idx = BitConverter.ToInt32(payload);
            Check(idx == nextExpected, $"ordered message {idx} arrived, expected {nextExpected}");
            Check(payload.SequenceEqual(Message(idx)), $"ordered message {idx} content");
            nextExpected = idx + 1;
        }
    }
    foreach (ref readonly var e in a.Poll())
    {
        if (e.Mode != DeliveryMode.Unreliable) continue;
        Check(e.Type == EventType.Acked || e.Type == EventType.Lost || e.Type == EventType.Expired,
              $"unexpected event {e.Type}");
        Check(e.Lane == 1, $"unreliable event on lane {e.Lane}");
        Check(e.Tag < Unreliable && !resolvedTags[e.Tag], $"tag {e.Tag} resolved twice");
        if (e.Tag < Unreliable) resolvedTags[e.Tag] = true;
        resolved++;
    }
}

Check(nextExpected == Ordered, $"delivered {nextExpected} of {Ordered} ordered messages");
{
    var sig = a.Signals;
    Check(sig.RateSafeBps > 0, "signals carry a rate"); // rtt is 0 here: both ends run in the same instant
    var bulk = new WeirMsg { Mode = DeliveryMode.ReliableOrdered };
    Check(a.Budget(now + 1_000, bulk, 1000).SafeBytes == 0, "what was sent without asking is owed first");
    Check(a.Budget(now + 100_000, bulk, 1000).SafeBytes >= 1000, "a budget is offered");
    a.SetRateBounds(0, 1_000_000);
    Check(a.Signals.RateSafeBps <= 1_000_000, "a ceiling clamps the safe rate");
    a.SetRateBounds(0, 0);
    Check(a.Probe(100) == Result.Ok, "probe accepted");
    var st = a.Stats;
    Check(st.BytesSent == st.PayloadBytesSent + st.RetransmitBytesSent + st.HeaderBytesSent + st.AckBytesSent +
                          st.PingBytesSent + st.PaddingBytesSent, "byte categories add up");
}
Check(resolved == Unreliable, $"resolved {resolved} of {Unreliable} unreliable tags");
var stats = a.Stats;
Check(stats.PacketsLost > 0, "losses were detected");
Check(stats.PacketsAcked > 0, "acks processed");
Check(stats.PacketsRefused == 0 && b.Stats.PacketsRefused == 0, "no datagram refused for lack of space");
Check(a.Stats.PacketsDropped == 0 && b.Stats.PacketsDropped == 0, "no datagram dropped");
Check(a.Send(DeliveryMode.Unreliable, new byte[Mtu], 0) == Result.TooBig, "oversized unreliable rejected");
Console.WriteLine($"dotnet loopback: ordered={nextExpected}/{Ordered} unreliable={resolved}/{Unreliable} " +
                  $"sent={stats.PacketsSent} acked={stats.PacketsAcked} lost={stats.PacketsLost} " +
                  $"srtt={stats.SmoothedRttUs / 1000}ms");
// No room to send: an empty buffer loses nothing, and the next look is a millisecond away.
{
    using var c = new Connection(ConfigFor(0xA0), now);
    Check(c.Send(DeliveryMode.Unreliable, new byte[10], 0) == Result.Ok, "send without room");
    Check(c.Emit(Span<byte>.Empty, now) == 0 && c.NextTimeoutUs == now + 1000, "an empty buffer says there is no room");
    Check(c.Emit(buffer, now) > 0, "what found no room is still there");
}
// The trace hook: native code calls a static method.
unsafe
{
    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    static void OnTrace(void* ctx, uint kind, ulong nowUs, ulong a, ulong b) => ++*(int*)ctx;
    int traced = 0;
    using var c = new Connection(ConfigFor(0xA0), now);
    c.SetTrace(&OnTrace, &traced);
    Check(c.Send(DeliveryMode.Unreliable, new byte[10], 0) == Result.Ok && c.Emit(buffer, now) > 0, "a datagram to trace");
    Check(traced > 0, "the trace hook is called");
}
// Handshake: a server and a client in one process, datagrams handed over directly.
{
    var serverKey = new byte[32];
    var seed = new byte[32];
    var user = new byte[64];
    var random = new byte[88];
    for (int i = 0; i < 32; i++) { serverKey[i] = (byte)(i * 3); seed[i] = (byte)(i + 9); }
    for (int i = 0; i < 64; i++) user[i] = (byte)(200 - i);
    for (int i = 0; i < 88; i++) random[i] = (byte)(i * 13 + 1);
    var token = Token.Write(serverKey, version: 3, expireS: 2_000_000, clientId: 4242, user, random);

    var scfg = Server.DefaultConfig();
    scfg.Conn.Mtu = Mtu;
    scfg.Version = 3;
    scfg.MaxClients = 4;
    scfg.SetServerKey(serverKey);
    using var server = new Server(scfg, seed, now);
    var ccfg = Client.DefaultConfig();
    ccfg.Conn.Mtu = Mtu;
    ccfg.Version = 3;
    using var client = new Client(ccfg, token, now);
    var clientAddr = new byte[] { 10, 0, 0, 1 };
    var addr = new byte[Server.AddressMax];
    var reply = new byte[Mtu];
    uint serverSide = uint.MaxValue;

    void PumpHandshake(Client client)
    {
        int n;
        while ((n = client.Emit(buffer, now)) > 0)
        {
            var r = server.Receive(buffer.AsSpan(0, n), clientAddr, now, 1_000_000, reply, out int rn);
            Check(r == Result.Ok, $"server receive returned {r}");
            if (rn > 0) client.Receive(reply.AsSpan(0, rn), now);
        }
        while ((n = server.Emit(buffer, addr, out int alen, out uint cl, now)) > 0)
        {
            Check(alen == 4 && addr.AsSpan(0, 4).SequenceEqual(clientAddr), "datagram addressed to the client");
            client.Receive(buffer.AsSpan(0, n), now);
        }
        foreach (ref readonly var e in server.Poll())
        {
            if (e.Type == ServerEventType.Connected)
            {
                serverSide = e.Client;
                Check(e.ClientId == 4242, $"client id {e.ClientId}");
                Check(server.UserData(e.Client)[1] == 199, "user data reaches the server");
            }
        }
    }

    client.Connection.Send(DeliveryMode.ReliableOrdered, "early"u8, 1);
    for (int tick = 0; tick < 500 && client.State == ClientState.Connecting; tick++)
    {
        now += 10_000;
        PumpHandshake(client);
    }
    Check(client.State == ClientState.Connected, $"client state {client.State}");
    Check(serverSide != uint.MaxValue, "server reported the connection");
    var sconn = server.ConnectionOf(serverSide);
    Check(sconn != null, "server connection exists");
    byte[] up = new byte[32], down = new byte[32], serverUp = new byte[32], serverDown = new byte[32];
    client.Connection.Keys(up, down);
    sconn!.Keys(serverDown, serverUp);
    Check(up.AsSpan().SequenceEqual(serverUp) && down.AsSpan().SequenceEqual(serverDown), "both ends have the same keys");
    sconn.Send(DeliveryMode.ReliableOrdered, "world"u8, 2);
    bool gotEarly = false, gotWorld = false;
    for (int tick = 0; tick < 100 && !(gotEarly && gotWorld); tick++)
    {
        now += 10_000;
        PumpHandshake(client);
        foreach (ref readonly var e in sconn.Poll())
            if (e.Type == EventType.Message && sconn.Payload(e).SequenceEqual("early"u8)) gotEarly = true;
        foreach (ref readonly var e in client.Connection.Poll())
            if (e.Type == EventType.Message && client.Connection.Payload(e).SequenceEqual("world"u8)) gotWorld = true;
    }
    Check(gotEarly && gotWorld, "messages crossed after the handshake");
    client.Close();
    bool disconnected = false;
    for (int tick = 0; tick < 100 && !disconnected; tick++)
    {
        now += 10_000;
        int n;
        while ((n = client.Emit(buffer, now)) > 0)
            server.Receive(buffer.AsSpan(0, n), clientAddr, now, 1_000_000, reply, out _);
        foreach (ref readonly var e in server.Poll())
            if (e.Type == ServerEventType.Disconnected && e.Reason == DisconnectReason.Closed) disconnected = true;
    }
    Check(disconnected, "server saw the close");
    Check(client.State == ClientState.Closed, $"client state after close {client.State}");
    server.Release(serverSide);
    Check(server.ConnectionOf(serverSide) == null, "slot released");
    client.Connection.Poll();
    Check(client.Reconnect(now) == Result.Ok, "over and polled dry, it can come back");
    Check(client.Reconnect(now) == Result.Invalid, "and now it is trying");
    using var other = new Client(ccfg, token, now);
    foreach (var c in new[] { client, other })
    {
        for (int tick = 0; tick < 500 && c.State == ClientState.Connecting; tick++)
        {
            now += 10_000;
            PumpHandshake(c);
        }
    }
    Check(client.State == ClientState.Connected, "a client comes back with its token");
    Check(other.State == ClientState.Denied && other.DenyReason == DenyReason.Token, "the token is for no other");
    Console.WriteLine("dotnet handshake: ok");
}

// Sync: the priority accumulator picks the most overdue ids that fit a budget.
{
    using var sync = new Sync(8);
    Check(sync.Set(1, 10, 100) == Result.Ok && sync.Set(2, 30, 100) == Result.Ok && sync.Set(3, 20, 1000) == Result.Ok,
          "sync entities registered");
    var ids = new ulong[8];
    int n = sync.Pick(1000, 150, ids);
    Check(n == 1 && ids[0] == 2, $"sync picked {n} ids, first {ids[0]}");
    Check(sync.LastSent(2) == 1000 && sync.Accumulated(1) == 10, "sync bookkeeping");
    Check(sync.Remove(3) == Result.Ok && sync.Count == 2, "sync removal");
    Console.WriteLine("dotnet sync: ok");
}

// Sockets: the runtime wrapper drives a server and a client over UDP on the loopback.
{
    var serverKey = new byte[32];
    var seed = new byte[32];
    var user = new byte[64];
    var random = new byte[88];
    Rt.Random(serverKey);
    Rt.Random(seed);
    Rt.Random(random);
    var token = Token.Write(serverKey, version: 5, expireS: Rt.WallS + 60, clientId: 7, user, random);
    using var srt = Transport.Udp("[::1]:0");
    using var crt = Transport.Udp("[::1]:0");
    var saddr = srt.LocalAddress;
    Check(saddr.Length == 19 && Rt.FormatAddress(saddr).StartsWith("[::1]:"), $"server address {Rt.FormatAddress(saddr)}");
    var scfg = Server.DefaultConfig();
    scfg.Version = 5;
    scfg.MaxClients = 2;
    scfg.SetServerKey(serverKey);
    using var server = new Server(scfg, seed, Rt.NowUs);
    var ccfg = Client.DefaultConfig();
    ccfg.Version = 5;
    ccfg.RetryIntervalUs = 50_000;
    using var client = new Client(ccfg, token, Rt.NowUs);
    ulong start = Rt.NowUs;
    uint serverSlot = uint.MaxValue;
    while (Rt.NowUs < start + 5_000_000 && client.State == ClientState.Connecting)
    {
        crt.ClientPump(client, saddr, Rt.NowUs);
        srt.ServerPump(server, Rt.NowUs, Rt.WallS);
        foreach (ref readonly var e in server.Poll())
            if (e.Type == ServerEventType.Connected) serverSlot = e.Client;
        Thread.Sleep(1);
    }
    Check(client.State == ClientState.Connected, $"socket client state {client.State}");
    Check(serverSlot != uint.MaxValue, "socket server saw the client");
    var sconn = server.ConnectionOf(serverSlot);
    Check(sconn != null, "socket server connection");
    client.Connection.Send(DeliveryMode.ReliableOrdered, "over sockets"u8, 1);
    bool got = false;
    while (Rt.NowUs < start + 10_000_000 && !got)
    {
        crt.ClientPump(client, saddr, Rt.NowUs);
        srt.ServerPump(server, Rt.NowUs, Rt.WallS);
        foreach (ref readonly var e in sconn!.Poll())
            if (e.Type == EventType.Message && sconn.Payload(e).SequenceEqual("over sockets"u8)) got = true;
        Thread.Sleep(1);
    }
    Check(got, "message crossed the sockets");
    Check(Rt.WaitMs(ulong.MaxValue, 0) == -1 && Rt.WaitMs(5_000, 1_000) == 4, "wait conversion");
    Console.WriteLine("dotnet sockets: ok");
}

// WebTransport: a self-signed certificate the client pins, a session on the loopback,
// a datagram each way. Skipped where the library was built without it.
if (!Rt.SelfSignedCertificate("localhost", out var certPem, out var keyPem, out var certHash))
{
    Console.WriteLine("dotnet webtransport: not built in, skipped");
}
else
{
    Check(certPem.StartsWith("-----BEGIN CERTIFICATE-----") && certHash.Length == 32, "self-signed certificate");
    using var l = new WebTransportListener(Rt.ParseAddress("127.0.0.1:0"), certPem, keyPem);
    var saddr = l.Address;
    using var crt = Transport.WebTransportConnect(saddr, "localhost", "/weir", certHash);
    Transport? srt = null;
    int ready = 0;
    ulong start = Rt.NowUs;
    while (Rt.NowUs < start + 5_000_000 && !(ready == 1 && srt != null))
    {
        srt ??= l.Accept();
        ready = crt.WebTransportReady();
        Thread.Sleep(1);
    }
    Check(ready == 1, $"webtransport client ready {ready}");
    Check(srt != null, "webtransport server session");
    if (srt == null) return 1;
    Check(crt.Mtu == 1100 && srt.Mtu == 1100, $"webtransport mtu {crt.Mtu}");
    Check(crt.Send("h3 datagram"u8, saddr) == 0, "webtransport send");
    var buf = new byte[Mtu];
    var from = new byte[Rt.AddressMax];
    int n = 0;
    start = Rt.NowUs;
    while (Rt.NowUs < start + 5_000_000 && n == 0)
    {
        n = srt.Receive(buf, from, out _, out _);
        if (n == 0) Thread.Sleep(1);
    }
    Check(n == 11 && buf.AsSpan(0, 11).SequenceEqual("h3 datagram"u8), $"webtransport server received {n}");
    srt.Dispose();
    Console.WriteLine("dotnet webtransport: ok");
}

if (failures > 0)
{
    Console.Error.WriteLine($"{failures} failure(s)");
    return 1;
}
Console.WriteLine("dotnet loopback: ok");
return 0;

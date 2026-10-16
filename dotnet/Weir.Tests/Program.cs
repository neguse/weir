// Loopback test of the C# wrapper: two connections exchange datagrams directly through
// a deterministic drop pattern; reliable ordered messages must all arrive in order and
// every tagged unreliable message must be reported acked or lost exactly once.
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
if (failures > 0)
{
    Console.Error.WriteLine($"{failures} failure(s)");
    return 1;
}
Console.WriteLine("dotnet loopback: ok");
return 0;

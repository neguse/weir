using System;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using UnityEngine;
using Weir;

// The C# wrapper inside a real Unity player: a server and a client over UDP on the
// loopback, with a trace hook, a WebTransport session when the library has one, and the
// sync helper. Writes WEIR_UNITY_OK or the failures to the player log and quits with the count.
public static unsafe class WeirUnityTest
{
    static int failures;

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    delegate void TraceFn(void* ctx, uint kind, ulong nowUs, ulong a, ulong b);
    static readonly TraceFn onTrace = OnTrace;

    [AOT.MonoPInvokeCallback(typeof(TraceFn))]
    static void OnTrace(void* ctx, uint kind, ulong nowUs, ulong a, ulong b) => ++*(int*)ctx;

    static void Check(bool cond, string what)
    {
        if (cond) return;
        failures++;
        Debug.LogError("CHECK failed: " + what);
    }

    static bool Same(ReadOnlySpan<byte> a, string s) => a.SequenceEqual(Encoding.UTF8.GetBytes(s));

    [RuntimeInitializeOnLoadMethod(RuntimeInitializeLoadType.AfterSceneLoad)]
    static void Run()
    {
        try
        {
            Sockets();
            WebTransport();
            SyncHelper();
        }
        catch (Exception e)
        {
            failures++;
            Debug.LogError("exception: " + e);
        }
        Debug.Log(failures == 0 ? "WEIR_UNITY_OK" : "WEIR_UNITY_FAILURES " + failures);
        Application.Quit(failures);
    }

    static void Sockets()
    {
        var serverKey = new byte[32];
        var seed = new byte[32];
        var user = new byte[64];
        var random = new byte[88];
        Rt.Random(serverKey);
        Rt.Random(seed);
        Rt.Random(random);
        var token = Token.Write(serverKey, 5, Rt.WallS + 60, 7, user, random);
        using var srt = Transport.Udp("[::1]:0");
        using var crt = Transport.Udp("[::1]:0");
        var saddr = srt.LocalAddress;
        Check(saddr.Length == 19, "server address " + Rt.FormatAddress(saddr));
        var scfg = Server.DefaultConfig();
        scfg.Version = 5;
        scfg.MaxClients = 2;
        scfg.SetServerKey(serverKey);
        using var server = new Server(scfg, seed, Rt.NowUs);
        var ccfg = Client.DefaultConfig();
        ccfg.Version = 5;
        ccfg.RetryIntervalUs = 50000;
        using var client = new Client(ccfg, token, Rt.NowUs);
        int traced = 0;
        client.Connection.SetTrace((delegate* unmanaged[Cdecl]<void*, uint, ulong, ulong, ulong, void>)
                                   Marshal.GetFunctionPointerForDelegate(onTrace), &traced);
        ulong start = Rt.NowUs;
        uint slot = uint.MaxValue;
        while (Rt.NowUs < start + 5000000 && client.State == ClientState.Connecting)
        {
            crt.ClientPump(client, saddr, Rt.NowUs);
            srt.ServerPump(server, Rt.NowUs, Rt.WallS);
            foreach (ref readonly var e in server.Poll())
                if (e.Type == ServerEventType.Connected) slot = e.Client;
            Thread.Sleep(1);
        }
        Check(client.State == ClientState.Connected, "client state " + client.State);
        Check(slot != uint.MaxValue, "server saw the client");
        var sconn = server.ConnectionOf(slot);
        Check(sconn != null, "server connection");
        if (sconn == null) return;
        client.Connection.Send(DeliveryMode.ReliableOrdered, Encoding.UTF8.GetBytes("in a unity player"), 1);
        bool got = false;
        start = Rt.NowUs;
        while (Rt.NowUs < start + 10000000 && !got)
        {
            crt.ClientPump(client, saddr, Rt.NowUs);
            srt.ServerPump(server, Rt.NowUs, Rt.WallS);
            foreach (ref readonly var e in sconn.Poll())
                if (e.Type == EventType.Message && Same(sconn.Payload(e), "in a unity player")) got = true;
            Thread.Sleep(1);
        }
        Check(got, "message crossed the sockets");
        Check(traced > 0, "the trace hook is called");
        Debug.Log("unity sockets: ok");
    }

    static void WebTransport()
    {
        if (!Rt.SelfSignedCertificate("localhost", out var certPem, out var keyPem, out var hash))
        {
            Debug.Log("unity webtransport: not built in, skipped");
            return;
        }
        using var l = new WebTransportListener(Rt.ParseAddress("127.0.0.1:0"), certPem, keyPem);
        var saddr = l.Address;
        using var crt = Transport.WebTransportConnect(saddr, "localhost", "/weir", hash);
        Transport? srt = null;
        int ready = 0;
        ulong start = Rt.NowUs;
        while (Rt.NowUs < start + 5000000 && !(ready == 1 && srt != null))
        {
            if (srt == null) srt = l.Accept();
            ready = crt.WebTransportReady();
            Thread.Sleep(1);
        }
        Check(ready == 1, "webtransport ready " + ready);
        Check(srt != null, "webtransport server session");
        if (srt == null) return;
        Check(crt.Send(Encoding.UTF8.GetBytes("h3 in unity"), saddr) == 0, "webtransport send");
        var buf = new byte[1200];
        var from = new byte[Rt.AddressMax];
        int n = 0;
        start = Rt.NowUs;
        while (Rt.NowUs < start + 5000000 && n == 0)
        {
            n = srt.Receive(buf, from, out _, out _);
            if (n == 0) Thread.Sleep(1);
        }
        Check(n == 11 && Same(new ReadOnlySpan<byte>(buf, 0, 11), "h3 in unity"), "webtransport received " + n);
        srt.Dispose();
        Debug.Log("unity webtransport: ok");
    }

    static void SyncHelper()
    {
        using var sync = new Sync(8);
        Check(sync.Set(1, 10, 100) == Result.Ok && sync.Set(2, 50, 100) == Result.Ok, "sync set");
        var ids = new ulong[8];
        int n = sync.Pick(1000, 150, ids);
        Check(n == 1 && ids[0] == 2, "sync picked " + n);
        Debug.Log("unity sync: ok");
    }
}

#!/usr/bin/env python3
"""Generates dotnet/Weir/NativeImports.cs: the same declarations as LibraryImport for
.NET and as DllImport for Unity (which has no source generators). Run from the repo root."""
import sys

FUNCS = [
    ("void", "weir_config_default", "WeirConfig* cfg"),
    ("nuint", "weir_conn_size", "WeirConfig* cfg"),
    ("void*", "weir_conn_init", "void* mem, nuint memLen, WeirConfig* cfg, ulong nowUs"),
    ("int", "weir_send", "void* c, WeirMsg* m, byte* data, nuint len"),
    ("int", "weir_recv", "void* c, byte* datagram, nuint len, ulong nowUs"),
    ("int", "weir_recv_ecn", "void* c, byte* datagram, nuint len, ulong nowUs, uint ecn"),
    ("nuint", "weir_emit", "void* c, byte* output, nuint cap, ulong nowUs"),
    ("ulong", "weir_next_timeout", "void* c"),
    ("nuint", "weir_poll", "void* c, WeirEvent* output, nuint cap"),
    ("nuint", "weir_event_capacity", "void* c"),
    ("byte*", "weir_recv_base", "void* c"),
    ("void", "weir_stats_get", "void* c, WeirStats* output"),
    ("void", "weir_conn_close", "void* c"),
    ("void", "weir_conn_resume", "void* c, ulong nowUs"),
    ("int", "weir_conn_rotate_keys", "void* c"),
    ("void", "weir_conn_keys", "void* c, byte* sendKey, byte* recvKey"),
    ("void", "weir_budget_get", "void* c, ulong nowUs, WeirMsg* m, nuint len, WeirBudget* output"),
    ("void", "weir_signals_get", "void* c, WeirSignals* output"),
    ("void", "weir_set_rate_bounds", "void* c, ulong minBps, ulong maxBps"),
    ("int", "weir_probe", "void* c, uint bytes"),
    ("void", "weir_conn_set_trace", "void* c, void* fn, void* ctx"), # IL2CPP throws when a parameter is a function pointer type
    ("nuint", "weir_token_write", "byte* output, nuint cap, byte* serverKey, uint version, ulong expireS, ulong clientId, byte* userData, byte* random"),
    ("void", "weir_client_config_default", "WeirClientConfig* cfg"),
    ("nuint", "weir_client_size", "WeirClientConfig* cfg"),
    ("void*", "weir_client_init", "void* mem, nuint memLen, WeirClientConfig* cfg, byte* token, nuint tokenLen, byte* random, ulong nowUs"),
    ("int", "weir_client_recv", "void* cl, byte* datagram, nuint len, ulong nowUs"),
    ("nuint", "weir_client_emit", "void* cl, byte* output, nuint cap, ulong nowUs"),
    ("ulong", "weir_client_next_timeout", "void* cl"),
    ("uint", "weir_client_state", "void* cl"),
    ("uint", "weir_client_deny_reason", "void* cl"),
    ("uint", "weir_client_server_version", "void* cl"),
    ("void*", "weir_client_conn", "void* cl"),
    ("nuint", "weir_client_resume_token", "void* cl, byte* output, nuint cap"),
    ("void", "weir_client_close", "void* cl"),
    ("void", "weir_server_config_default", "WeirServerConfig* cfg"),
    ("nuint", "weir_server_size", "WeirServerConfig* cfg"),
    ("void*", "weir_server_init", "void* mem, nuint memLen, WeirServerConfig* cfg, byte* seed, ulong nowUs"),
    ("int", "weir_server_recv", "void* sv, byte* datagram, nuint len, byte* addr, nuint addrLen, ulong nowUs, ulong wallS, byte* reply, nuint replyCap, nuint* replyLen"),
    ("int", "weir_server_recv_ecn", "void* sv, byte* datagram, nuint len, byte* addr, nuint addrLen, uint ecn, ulong nowUs, ulong wallS, byte* reply, nuint replyCap, nuint* replyLen"),
    ("nuint", "weir_server_emit", "void* sv, byte* output, nuint cap, byte* addr, nuint* addrLen, uint* client, ulong nowUs"),
    ("ulong", "weir_server_next_timeout", "void* sv"),
    ("nuint", "weir_server_poll", "void* sv, WeirServerEvent* output, nuint cap"),
    ("void*", "weir_server_conn", "void* sv, uint client"),
    ("byte*", "weir_server_user_data", "void* sv, uint client"),
    ("ulong", "weir_server_client_id", "void* sv, uint client"),
    ("byte*", "weir_server_client_addr", "void* sv, uint client, nuint* addrLen"),
    ("void", "weir_server_disconnect", "void* sv, uint client"),
    ("void", "weir_server_release", "void* sv, uint client"),
    ("uint", "weir_server_max_clients", "void* sv"),
    ("void", "weir_sync_config_default", "WeirSyncConfig* cfg"),
    ("nuint", "weir_sync_size", "WeirSyncConfig* cfg"),
    ("void*", "weir_sync_init", "void* mem, nuint memLen, WeirSyncConfig* cfg"),
    ("int", "weir_sync_set", "void* s, ulong id, uint priority, uint cost"),
    ("int", "weir_sync_remove", "void* s, ulong id"),
    ("uint", "weir_sync_count", "void* s"),
    ("nuint", "weir_sync_pick", "void* s, ulong nowUs, uint budgetBytes, ulong* ids, nuint cap"),
    ("ulong", "weir_sync_last_sent", "void* s, ulong id"),
    ("ulong", "weir_sync_accumulated", "void* s, ulong id"),
    # rt/weir_rt.h
    ("nuint", "weir_rt_addr_parse", "byte* text, byte* addr, nuint cap"),
    ("nuint", "weir_rt_addr_format", "byte* addr, nuint addrLen, byte* output, nuint cap"),
    ("ulong", "weir_rt_now_us", ""),
    ("ulong", "weir_rt_wall_s", ""),
    ("int", "weir_rt_random", "byte* output, nuint n"),
    ("int", "weir_rt_send", "void* t, byte* data, nuint len, byte* addr, nuint addrLen, uint ecn"),
    ("int", "weir_rt_recv", "void* t, byte* buf, nuint cap, byte* addr, nuint* addrLen, uint* ecn"),
    ("uint", "weir_rt_mtu", "void* t"),
    ("int", "weir_rt_fd", "void* t"),
    ("void", "weir_rt_close", "void* t"),
    ("int", "weir_rt_error", "void* t"),
    ("nuint", "weir_rt_local_addr", "void* t, byte* addr, nuint cap"),
    ("void", "weir_rt_udp_config_default", "WeirRtUdpConfig* cfg"),
    ("void*", "weir_rt_udp_open", "WeirRtUdpConfig* cfg"),
    ("void*", "weir_rt_tcp_connect", "byte* addr, nuint addrLen, uint mtu"),
    ("void*", "weir_rt_tcp_listen", "byte* addr, nuint addrLen, uint mtu"),
    ("void*", "weir_rt_tcp_accept", "void* l"),
    ("int", "weir_rt_listener_fd", "void* l"),
    ("nuint", "weir_rt_listener_addr", "void* l, byte* addr, nuint cap"),
    ("void", "weir_rt_listener_close", "void* l"),
    ("int", "weir_rt_tcp_ready", "void* t"),
    ("void*", "weir_rt_ws_connect", "byte* addr, nuint addrLen, byte* host, byte* path, uint mtu"),
    ("void*", "weir_rt_ws_accept", "void* l"),
    ("int", "weir_rt_ws_ready", "void* t"),
    ("void*", "weir_rt_wt_connect", "byte* addr, nuint addrLen, byte* host, byte* path, byte* certSha256, uint mtu"),
    ("int", "weir_rt_wt_ready", "void* t"),
    ("void*", "weir_rt_wt_listen", "byte* addr, nuint addrLen, byte* certPem, byte* keyPem, uint mtu"),
    ("void*", "weir_rt_wt_accept", "void* l"),
    ("int", "weir_rt_wt_listener_fd", "void* l"),
    ("nuint", "weir_rt_wt_listener_addr", "void* l, byte* addr, nuint cap"),
    ("void", "weir_rt_wt_listener_close", "void* l"),
    ("int", "weir_rt_wt_selfsigned", "byte* cn, byte* certPem, nuint certCap, byte* keyPem, nuint keyCap, byte* sha256"),
    ("nuint", "weir_rt_server_pump", "void* sv, void* t, ulong nowUs, ulong wallS"),
    ("nuint", "weir_rt_client_pump", "void* cl, void* t, byte* serverAddr, nuint addrLen, ulong nowUs"),
    ("int", "weir_rt_wait_ms", "ulong nextTimeoutUs, ulong nowUs"),
    ("void*", "weir_pcap_open", "byte* path, byte* comment"),
    ("int", "weir_pcap_write", "void* p, ulong nowUs, byte* datagram, nuint len, byte* src, nuint srcLen, byte* dst, nuint dstLen"),
    ("int", "weir_pcap_keys", "void* p, byte* sendKey, byte* recvKey"),
    ("void", "weir_pcap_close", "void* p"),
    ("void*", "weir_pcap_open_read", "byte* path"),
    ("int", "weir_pcap_next", "void* r, ulong* tsUs, byte* output, nuint cap, nuint* len, byte* src, nuint* srcLen, byte* dst, nuint* dstLen"),
    ("int", "weir_pcap_reader_keys", "void* r, byte* sendKey, byte* recvKey"),
    ("void", "weir_pcap_close_read", "void* r"),
    ("nuint", "weir_pcap_replay", "void* r, void* c, byte* to, nuint toLen, nuint* accepted"),
]

HEAD = """// Generated by dotnet/gen_imports.py from its table. Do not edit; edit the table.
using System;
using System.Runtime.InteropServices;

namespace Weir
{
    internal static unsafe partial class Native
    {
#if UNITY_5_3_OR_NEWER
#if UNITY_IOS || UNITY_TVOS || UNITY_VISIONOS || UNITY_WEBGL
        // Static linking: the library is part of the player (libweir_full.a).
        public const string Lib = "__Internal";
#else
        public const string Lib = "weir";
#endif
"""

MID = """#else
        public const string Lib = "weir";
"""

TAIL = """#endif
    }
}
"""

def main():
    out = [HEAD]
    for ret, name, args in FUNCS:
        out.append("        [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]\n")
        out.append(f"        public static extern {ret} {name}({args});\n\n")
    out.append(MID)
    for ret, name, args in FUNCS:
        out.append("        [LibraryImport(Lib)]\n")
        out.append(f"        public static partial {ret} {name}({args});\n\n")
    out.append(TAIL)
    text = "".join(out).replace("\n\n#else", "\n#else").replace("\n\n#endif\n    }", "\n#endif\n    }")
    sys.stdout.write(text)

if __name__ == "__main__":
    main()

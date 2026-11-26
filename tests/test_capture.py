"""Tests for capture.parse and replay.read_records, checked against recordings/README.md."""
import socket
import struct
from collections import Counter
from functools import cache

from scapy.all import ARP, IP, TCP, UDP, Ether, wrpcap

import capture
import knock_checker
from capture import ArpRecord, TcpRecord, kernel_stats, live_filter, load_config, parse
from replay import read_records

CONFIG = load_config()
PROTECTED = CONFIG["protected_ip"]
KNOCK_PORT = CONFIG["knock"]["udp_port"]
KALI_IP, KALI_MAC = "192.168.56.20", "08:00:27:f6:ba:fa"
WINDOWS_IP, WINDOWS_MAC = "192.168.56.1", "0a:00:27:00:00:02"
UBUNTU_MAC = "08:00:27:ef:31:a9"


def no_knock(packet):
    raise AssertionError("no knock expected here")


@cache
def records(name):
    return tuple(read_records(f"recordings/{name}", PROTECTED, KNOCK_PORT))


def tcp(name):
    return [r for r in records(name) if isinstance(r, TcpRecord)]


# --- recordings ---

def test_t3_syn_scan_and_our_replies():
    rs = tcp("t3_syn.pcap")
    syns = [r for r in rs if r.direction == "in" and r.src_ip == KALI_IP and r.flags == "S"]
    our_rsts = [r for r in rs if r.direction == "out" and r.dst_ip == KALI_IP and "R" in r.flags]
    syn_acks = [r for r in rs if r.direction == "out" and r.dst_ip == KALI_IP and r.flags == "SA"]
    assert len(syns) == 1000
    assert len({r.dport for r in syns}) == 1000
    assert len(our_rsts) == 999
    assert [r.sport for r in syn_acks] == [22]


def test_t5_stealth_flags():
    for name, flags in [("t5_null.pcap", ""), ("t5_fin.pcap", "F"), ("t5_xmas.pcap", "FPU")]:
        probes = [r for r in tcp(name) if r.direction == "in" and r.src_ip == KALI_IP]
        assert len(probes) == 1001, name
        assert {r.flags for r in probes} == {flags}, name


def test_t6_uses_packet_time():
    syns = [r for r in tcp("t6_slow.pcap") if r.direction == "in" and r.flags == "S"]
    assert len(syns) == 24
    gaps = [b.time - a.time for a, b in zip(syns, syns[1:])]
    assert all(abs(gap - 15.0) < 0.1 for gap in gaps)


def test_t7_decoys_share_kali_mac():
    syns = [r for r in tcp("t7_decoy.pcap") if r.direction == "in" and r.flags == "S"]
    assert len(syns) == 11000
    assert len({r.src_ip for r in syns}) == 11
    assert {r.src_mac for r in syns} == {KALI_MAC}


def test_t8_spoof_macs_and_arp():
    rs = records("t8_spoof.pcap")
    spoofed = [r for r in rs if isinstance(r, TcpRecord) and r.direction == "in" and r.sport == 40123]
    assert len(spoofed) == 30
    assert {(r.src_ip, r.src_mac) for r in spoofed} == {(WINDOWS_IP, KALI_MAC)}
    syn_acks = [r for r in rs if isinstance(r, TcpRecord) and r.flags == "SA" and r.dport == 40123]
    assert len(syn_acks) == 5
    assert {r.dst_mac for r in syn_acks} == {WINDOWS_MAC}
    arp = {(r.sender_ip, r.sender_mac) for r in rs if isinstance(r, ArpRecord)}
    assert (WINDOWS_IP, WINDOWS_MAC) in arp
    assert (KALI_IP, KALI_MAC) in arp
    assert (PROTECTED, UBUNTU_MAC) in arp


def test_every_tcp_record_has_a_direction():
    assert {r.direction for r in tcp("t1_web.pcap")} == {"in", "out"}


def test_replay_gives_the_same_records_every_time():
    first = tuple(read_records("recordings/t6_slow.pcap", PROTECTED, KNOCK_PORT))
    second = tuple(read_records("recordings/t6_slow.pcap", PROTECTED, KNOCK_PORT))
    assert first == second


# --- hand-made packets ---

def make(packet, time=100.0):
    packet = Ether(bytes(packet))   # build it like a captured packet
    packet.time = time
    return packet


def test_parse_tcp_fields_and_direction():
    p = make(Ether(src=KALI_MAC, dst=UBUNTU_MAC) / IP(src=KALI_IP, dst=PROTECTED)
             / TCP(sport=5555, dport=80, flags="S"))
    assert parse(p, PROTECTED, KNOCK_PORT, no_knock) == TcpRecord(
        100.0, KALI_MAC, UBUNTU_MAC, KALI_IP, PROTECTED, 5555, 80, "S", "in")
    reply = make(Ether(src=UBUNTU_MAC, dst=KALI_MAC) / IP(src=PROTECTED, dst=KALI_IP)
                 / TCP(sport=80, dport=5555, flags="RA"))
    assert parse(reply, PROTECTED, KNOCK_PORT, no_knock).direction == "out"


def test_parse_ignores_traffic_of_other_machines():
    p = make(Ether() / IP(src=KALI_IP, dst=WINDOWS_IP) / TCP(dport=80))
    assert parse(p, PROTECTED, KNOCK_PORT, no_knock) is None


def test_parse_arp_reply():
    p = make(Ether(src=WINDOWS_MAC) / ARP(op=2, hwsrc=WINDOWS_MAC, psrc=WINDOWS_IP, pdst=PROTECTED))
    assert parse(p, PROTECTED, KNOCK_PORT, no_knock) == ArpRecord(100.0, "reply", WINDOWS_MAC, WINDOWS_IP, PROTECTED)


def test_knock_packet_goes_to_knock_handler():
    knocks = []
    p = make(Ether() / IP(src=WINDOWS_IP, dst=PROTECTED) / UDP(sport=50000, dport=KNOCK_PORT) / b"signed")
    assert parse(p, PROTECTED, KNOCK_PORT, on_knock=knocks.append) is None
    assert len(knocks) == 1


def test_other_udp_is_not_a_knock():
    knocks = []
    p = make(Ether() / IP(src=WINDOWS_IP, dst=PROTECTED) / UDP(dport=53))
    assert parse(p, PROTECTED, KNOCK_PORT, on_knock=knocks.append) is None
    assert knocks == []


def test_udp_to_knock_port_of_another_machine_is_not_a_knock():
    knocks = []
    p = make(Ether() / IP(src=KALI_IP, dst=WINDOWS_IP) / UDP(dport=KNOCK_PORT))
    assert parse(p, PROTECTED, KNOCK_PORT, on_knock=knocks.append) is None
    assert knocks == []


def test_live_filter_lets_knocks_through():
    assert live_filter(PROTECTED, KNOCK_PORT) == (
        f"tcp or arp or (udp dst port {KNOCK_PORT} and dst host {PROTECTED})")


# --- replay never reaches the real knock checker ---

def test_replay_never_calls_the_real_knock_checker(tmp_path, monkeypatch, capsys):
    real_calls = []
    monkeypatch.setattr(knock_checker, "handle_knock", real_calls.append, raising=False)
    knock = make(Ether() / IP(src=WINDOWS_IP, dst=PROTECTED) / UDP(dport=KNOCK_PORT) / b"signed")
    path = tmp_path / "knock.pcap"
    wrpcap(str(path), [knock])
    assert list(read_records(str(path), PROTECTED, KNOCK_PORT)) == []
    assert real_calls == []
    assert "not passed on" in capsys.readouterr().out


def test_live_knock_reaches_the_knock_checker(monkeypatch):
    real_calls = []
    monkeypatch.setattr(knock_checker, "handle_knock", real_calls.append, raising=False)
    knock = make(Ether() / IP(src=WINDOWS_IP, dst=PROTECTED) / UDP(dport=KNOCK_PORT))
    parse(knock, PROTECTED, KNOCK_PORT, on_knock=capture.send_knock)
    assert real_calls == [knock]


# --- live mode, with the socket and sniff replaced (no root needed) ---

class FakeSocket:
    """Behaves like the kernel for the options we use.

    PACKET_STATISTICS: 3 packets, 1 dropped, then reset to zero.
    SO_RCVBUFFORCE / SO_RCVBUF: stores the request, reports it doubled.
    """
    def __init__(self):
        self.ins = self
        self.reads = 0
        self.rcvbuf = 212992        # a typical Linux default
        self.closed = False

    def setsockopt(self, level, option, value):
        assert (level, option) == (socket.SOL_SOCKET, capture.SO_RCVBUFFORCE)
        self.rcvbuf = 2 * value

    def getsockopt(self, level, option, size=None):
        if (level, option) == (socket.SOL_SOCKET, socket.SO_RCVBUF):
            return self.rcvbuf
        assert (level, option) == (capture.SOL_PACKET, capture.PACKET_STATISTICS)
        self.reads += 1
        return struct.pack("II", 3, 1) if self.reads == 1 else struct.pack("II", 0, 0)

    def close(self):
        self.closed = True


def test_kernel_stats_reads_packets_and_drops():
    assert kernel_stats(FakeSocket()) == (3, 1)


def test_open_socket_sets_the_big_receive_buffer(monkeypatch):
    sock = FakeSocket()
    monkeypatch.setattr(capture.conf, "L2listen", lambda iface, filter: sock)
    assert capture.open_socket("enp0s8", "tcp") is sock
    assert capture.receive_buffer(sock) == 2 * 32 * 1024 * 1024


def test_live_reports_summaries_never_records(monkeypatch):
    sock = FakeSocket()
    syn = make(Ether(src=KALI_MAC, dst=UBUNTU_MAC) / IP(src=KALI_IP, dst=PROTECTED) / TCP(dport=80))
    knock = make(Ether() / IP(src=WINDOWS_IP, dst=PROTECTED) / UDP(dport=KNOCK_PORT))
    calls = Counter()

    def fake_sniff(opened_socket, prn, store, timeout, chainCC):
        assert opened_socket is sock and store is False and chainCC is True
        calls["sniff"] += 1
        if calls["sniff"] == 3:
            raise KeyboardInterrupt     # the operator presses Ctrl+C
        prn(syn)
        prn(knock)

    monkeypatch.setattr(capture, "open_socket", lambda interface, bpf: sock)
    monkeypatch.setattr(capture, "sniff", fake_sniff)
    records, knocks, lines = [], [], []
    capture.run_live(records.append, "enp0s8", PROTECTED, KNOCK_PORT,
                     on_knock=knocks.append, report=lines.append)

    assert len(records) == 2 and len(knocks) == 2
    assert lines == [
        "receive buffer: 212992 bytes",
        "tcp in 1, tcp out 0, arp 0, knocks 1 | decoded 2 | kernel: 3 packets, 1 dropped",
        "tcp in 2, tcp out 0, arp 0, knocks 2 | decoded 4 | kernel: 3 packets, 1 dropped",
        "stopped: tcp in 2, tcp out 0, arp 0, knocks 2 | decoded 4 | kernel: 3 packets, 1 dropped",
    ]
    assert sock.closed

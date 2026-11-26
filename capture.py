"""Live capture with Scapy: reads packet headers and passes them on. Role A.

parse() turns one Scapy packet into a small record. Live capture (here) and
replay.py both use it, so a recording and live traffic go through exactly the
same code. Only header fields are read, never the packet contents.
"""
import socket
import struct
import sys
from collections import Counter
from dataclasses import dataclass

import yaml
from scapy.all import ARP, IP, TCP, UDP, Ether, conf, sniff

import knock_checker


@dataclass(frozen=True)
class TcpRecord:
    time: float        # the time stored in the packet, not the clock time
    src_mac: str
    dst_mac: str
    src_ip: str
    dst_ip: str
    sport: int
    dport: int
    flags: str         # Scapy letters: "S" SYN, "SA" SYN-ACK, "RA" RST-ACK, "FPU" Xmas, "" no flags
    direction: str     # "in": sent to the protected machine; "out": sent by it (our replies)

    def __str__(self) -> str:
        flags = self.flags or "-"
        return (f"{self.time:.6f} tcp {self.direction:3} {self.src_ip}:{self.sport} > "
                f"{self.dst_ip}:{self.dport} {flags:4} mac {self.src_mac}")


@dataclass(frozen=True)
class ArpRecord:
    time: float
    op: str            # "request" or "reply"
    sender_mac: str    # the sender says: sender_ip is at sender_mac
    sender_ip: str
    target_ip: str

    def __str__(self) -> str:
        return (f"{self.time:.6f} arp {self.op:7} {self.sender_ip} is at {self.sender_mac}"
                f" (asks about {self.target_ip})")


def load_config(path: str = "config.yaml") -> dict:
    with open(path) as f:
        return yaml.safe_load(f)


def send_knock(packet) -> None:
    """Live only: hands a knock packet to Role B, which may open the firewall.

    Prints instead until knock_checker.handle_knock exists. Replay never uses this.
    """
    handler = getattr(knock_checker, "handle_knock", None)
    if handler is None:
        print(f"knock packet from {packet[IP].src} (knock_checker.handle_knock not built yet)")
    else:
        handler(packet)


def parse(packet, protected_ip: str, knock_port: int, on_knock):
    """Returns a TcpRecord, an ArpRecord, or None for packets we don't use.

    A UDP packet to the protected machine's knock port is passed to on_knock and
    gives no record. on_knock has no default on purpose: the caller must choose
    between the real knock checker (live) and a harmless stand-in (replay).
    """
    if not packet.haslayer(Ether):
        return None
    time = float(packet.time)

    if packet.haslayer(ARP):
        arp = packet[ARP]
        op = {1: "request", 2: "reply"}.get(arp.op)
        if op is None:
            return None
        return ArpRecord(time, op, arp.hwsrc, arp.psrc, arp.pdst)

    if not packet.haslayer(IP):
        return None
    ip = packet[IP]

    if packet.haslayer(UDP):
        if ip.dst == protected_ip and packet[UDP].dport == knock_port:
            on_knock(packet)
        return None

    if not packet.haslayer(TCP):
        return None
    if ip.dst == protected_ip:
        direction = "in"
    elif ip.src == protected_ip:
        direction = "out"
    else:
        return None     # not to or from the protected machine
    tcp = packet[TCP]
    ether = packet[Ether]
    return TcpRecord(time, ether.src, ether.dst, ip.src, ip.dst,
                     tcp.sport, tcp.dport, str(tcp.flags), direction)


def live_filter(protected_ip: str, knock_port: int) -> str:
    """The capture filter: TCP and ARP like the recordings, plus knock packets."""
    return f"tcp or arp or (udp dst port {knock_port} and dst host {protected_ip})"


SUMMARY_SECONDS = 5      # how often live mode prints its one-line summary
# From the Linux headers; Python's socket module doesn't name them on this build.
SOL_PACKET = 263         # <linux/socket.h>: options of packet (capture) sockets
PACKET_STATISTICS = 6    # <linux/if_packet.h>: struct tpacket_stats, two unsigned ints
SO_RCVBUFFORCE = 33      # <asm-generic/socket.h>: set the receive buffer above the normal limit (root only)
RECEIVE_BUFFER_BYTES = 32 * 1024 * 1024   # room for a whole fast-scan burst while we decode


def open_socket(interface: str, bpf: str):
    """Opens the capture socket (needs root). Kept separate so tests can replace it."""
    sock = conf.L2listen(iface=interface, filter=bpf)
    set_receive_buffer(sock, RECEIVE_BUFFER_BYTES)
    return sock


def set_receive_buffer(sock, size: int) -> None:
    """Lets the kernel queue up to size bytes of packets while we are still decoding.

    Scapy's default buffer held only a few hundred packets, so most of a
    1.5-second fast scan was dropped (live T3: 1651 of 2017). SO_RCVBUFFORCE
    goes above the normal limit (net.core.rmem_max), which needs root.
    """
    sock.ins.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, size)


def receive_buffer(sock) -> int:
    """The size the kernel actually gave (Linux reports double the request: the
    extra half is for its own bookkeeping of each packet)."""
    return sock.ins.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)


def kernel_stats(sock) -> tuple[int, int]:
    """(packets, dropped) that the kernel counted for our socket since the last call.

    packets counts every packet that passed our filter, dropped ones included.
    Reading the numbers resets them to zero, so the caller adds them up.
    """
    raw = sock.ins.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8)
    return struct.unpack("II", raw)


def summary_line(counts: Counter, kernel_packets: int, kernel_dropped: int) -> str:
    return (f"tcp in {counts['tcp in']}, tcp out {counts['tcp out']}, arp {counts['arp']}, "
            f"knocks {counts['knock']} | decoded {counts['decoded']} | "
            f"kernel: {kernel_packets} packets, {kernel_dropped} dropped")


def run_live(handle_record, interface: str, protected_ip: str, knock_port: int,
             on_knock, report=print) -> None:
    """Captures from the network card until Ctrl+C. Needs root.

    Records go to handle_record, never to the screen: in live mode the screen
    may be an SSH session to this machine, so printing every record would
    create new packets to capture and print, without end. Instead, report gets
    the receive buffer size once, then one summary line every SUMMARY_SECONDS
    and a final one at Ctrl+C.
    """
    counts = Counter()
    kernel = [0, 0]      # packets, dropped (totals since the start)

    def count_knock(packet):
        counts["knock"] += 1
        on_knock(packet)

    def on_packet(packet):
        counts["decoded"] += 1
        record = parse(packet, protected_ip, knock_port, count_knock)
        if isinstance(record, TcpRecord):
            counts[f"tcp {record.direction}"] += 1
        elif isinstance(record, ArpRecord):
            counts["arp"] += 1
        if record is not None:
            handle_record(record)

    def add_kernel_stats():
        packets, dropped = kernel_stats(sock)
        kernel[0] += packets
        kernel[1] += dropped

    sock = open_socket(interface, live_filter(protected_ip, knock_port))
    report(f"receive buffer: {receive_buffer(sock)} bytes")
    try:
        # The socket stays open between sniff calls, so the kernel keeps
        # queueing packets while we print: none are missed.
        while True:
            sniff(opened_socket=sock, prn=on_packet, store=False,
                  timeout=SUMMARY_SECONDS, chainCC=True)
            add_kernel_stats()
            report(summary_line(counts, *kernel))
    except KeyboardInterrupt:
        add_kernel_stats()
        report("stopped: " + summary_line(counts, *kernel))
    finally:
        sock.close()


if __name__ == "__main__":
    # Usage: sudo .venv/bin/python capture.py [records.txt]
    # With a file name, every record is also written to that file (never to the screen).
    config = load_config()
    log = open(sys.argv[1], "w") if len(sys.argv) > 1 else None

    def handle_record(record):
        if log is not None:
            log.write(f"{record}\n")

    try:
        run_live(handle_record, config["interface"], config["protected_ip"],
                 config["knock"]["udp_port"], on_knock=send_knock)
    except PermissionError:
        raise SystemExit("Live capture needs root: sudo .venv/bin/python capture.py")
    finally:
        if log is not None:
            log.close()

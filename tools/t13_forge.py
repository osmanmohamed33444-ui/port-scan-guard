"""T13 (Hide: forged knocks), live. Run on Kali, as root. Role B test tool.

It plays an attacker who has no admin private key and sends knocks that try
to pass anyway. Every one must be rejected, with its own reason, and Kali must
never get SSH.

  sudo python3 t13_forge.py --iface eth1 --name ADMIN_NAME             # forgeries 1-5
  sudo python3 t13_forge.py --iface eth1 --name ADMIN_NAME --sniff     # and 6-8

ADMIN_NAME is the admin's name on the knocks (admin_keys/ADMIN_NAME.pub on
Ubuntu): with an unknown name a knock fails earlier, before its signature is
checked. The knocks carry Kali's current time and Kali's address, so the only
thing wrong with each one is the thing the test is about.

1. unsigned: the text only, no signature
2. a signature of 64 zero bytes
3. signed with a key Kali made itself, under the admin's name
4. signed with Kali's key under a name that is not an admin
5. random bytes
With --sniff, it first records one real knock from the admin (Kali's network
card needs promiscuous mode "Allow All"), then sends three changed copies;
the original signature can't match any of them:
6. the address changed to Kali's
7. the time changed to now
8. the nonce changed, as an attacker would to get past the replay check

Needs Scapy and the cryptography library (both are on Kali). Sends only to
192.168.56.0/24.
"""
import argparse
import os
import secrets
import time

LAB_PREFIX = "192.168.56."
SIGNATURE_BYTES = 64


def text(name: str, ip: str, sent: float, nonce: str) -> bytes:
    return f"{name}|{ip}|{sent:.3f}|{nonce}".encode()


def forged_payloads(name: str, my_ip: str, now: float, key) -> list[tuple[str, bytes, str]]:
    """Knocks 1-5: (what it is, the UDP payload, the start of the expected rejection reason).
    key is an Ed25519 private key that is NOT an admin's."""
    message = text(name, my_ip, now, secrets.token_hex(16))
    stranger = text("eve", my_ip, now, secrets.token_hex(16))
    return [
        ("1 unsigned (text only)", message, "not a valid knock (bad format)"),
        ("2 zero signature", message + bytes(SIGNATURE_BYTES), "bad signature"),
        ("3 signed with Kali's own key", message + key.sign(message), "bad signature"),
        ("4 unknown admin 'eve'", stranger + key.sign(stranger), "unknown admin 'eve'"),
        ("5 random bytes", os.urandom(100), "not a valid knock (bad format)"),
    ]


def changed_copies(recorded: bytes, my_ip: str, now: float) -> list[tuple[str, bytes, str]]:
    """Knocks 6-8: a real knock with one field changed and its original signature kept."""
    message, signature = recorded[:-SIGNATURE_BYTES], recorded[-SIGNATURE_BYTES:]
    name, ip, sent, nonce = message.decode().split("|")
    return [
        ("6 address changed to Kali's", f"{name}|{my_ip}|{sent}|{nonce}".encode() + signature,
         "bad signature"),
        ("7 time changed to now", f"{name}|{ip}|{now:.3f}|{nonce}".encode() + signature,
         "bad signature"),
        ("8 nonce changed", f"{name}|{ip}|{sent}|{secrets.token_hex(16)}".encode() + signature,
         "bad signature"),
    ]


def main() -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from scapy.all import IP, UDP, Raw, get_if_addr, send, sniff

    parser = argparse.ArgumentParser(description="T13: send forged knocks; every one must be rejected.")
    parser.add_argument("--iface", required=True, help="Kali's lab network card, e.g. eth1")
    parser.add_argument("--name", required=True, help="the admin's name on the knocks")
    parser.add_argument("--target", default="192.168.56.10")
    parser.add_argument("--port", type=int, default=40000)
    parser.add_argument("--sniff", action="store_true", help="also record a real knock and send changed copies")
    parser.add_argument("--wait", type=int, default=120, help="seconds to wait for the admin's knock")
    args = parser.parse_args()
    if not args.target.startswith(LAB_PREFIX):
        raise SystemExit("the target must be in the lab network 192.168.56.0/24")
    my_ip = get_if_addr(args.iface)

    def send_all(knocks):
        for label, payload, expected in knocks:
            send(IP(dst=args.target) / UDP(sport=40001, dport=args.port) / Raw(payload),
                 iface=args.iface, verbose=False)
            print(f"{time.strftime('%H:%M:%S')} sent {label:30} expect: knock rejected from {my_ip}: {expected}")
            time.sleep(1.5)

    send_all(forged_payloads(args.name, my_ip, time.time(), Ed25519PrivateKey.generate()))
    if args.sniff:
        print(f"waiting up to {args.wait} s for the admin's knock; knock from the admin host now")
        packets = sniff(iface=args.iface, count=1, timeout=args.wait,
                        filter=f"udp and dst host {args.target} and dst port {args.port} and not src host {my_ip}")
        if not packets:
            raise SystemExit("no knock seen: is promiscuous mode 'Allow All' on, and did the admin knock?")
        recorded = bytes(packets[0][UDP].payload)
        print(f"recorded: {recorded[:-SIGNATURE_BYTES].decode(errors='replace')}")
        send_all(changed_copies(recorded, my_ip, time.time()))
    print("done: read main.py's output on Ubuntu; no line may say 'knock accepted from " + my_ip + "'")


if __name__ == "__main__":
    main()

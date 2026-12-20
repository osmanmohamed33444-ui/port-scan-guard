"""T13 (Hide: forged knocks), the half only the admin can run. Role B test tool.

Some forgeries need a valid signature, so that the check behind it is the one
that rejects them: an old time, a time in the future, and an address that is
not the sender's. Only the admin's private key can make those, so this runs
on the admin host, from the repository folder (needs no root):

  python -m tools.t13_admin ADMIN_NAME 192.168.56.10

It uses knock_client's own build_knock and keys/ADMIN_NAME.key, and sends:
1. a knock signed 60 s ago                 -> expired (60.0 s old, the limit is 30 s)
2. a knock signed 60 s in the future       -> time is in the future (60.0 s ahead ...)
3. a knock that names Kali's address       -> the address in the knock (192.168.56.20)
                                              is not the sender (<admin address>)
None of them opens SSH. Sends only inside 192.168.56.0/24.
"""
import argparse
import socket
import time

import yaml
from cryptography.hazmat.primitives import serialization

from knock_client import HERE, KEYS_DIR, build_knock, my_address

LAB_PREFIX = "192.168.56."
KALI_IP = "192.168.56.20"


def signed_forgeries(name: str, my_ip: str, key, now: float) -> list[tuple[str, bytes, str]]:
    """(what it is, the UDP payload, the start of the expected rejection reason)."""
    return [
        ("1 signed 60 s ago", build_knock(name, my_ip, key, now - 60), "expired"),
        ("2 signed 60 s in the future", build_knock(name, my_ip, key, now + 60), "time is in the future"),
        ("3 names Kali's address", build_knock(name, KALI_IP, key, now),
         f"the address in the knock ({KALI_IP}) is not the sender ({my_ip})"),
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description="T13: validly signed knocks that must still be rejected.")
    parser.add_argument("name", help="your admin name (keys/NAME.key)")
    parser.add_argument("server", help="the protected machine, e.g. 192.168.56.10")
    args = parser.parse_args()
    if not args.server.startswith(LAB_PREFIX):
        raise SystemExit("the server must be in the lab network 192.168.56.0/24")
    with open(HERE / "config.yaml") as f:
        port = yaml.safe_load(f)["knock"]["udp_port"]
    key = serialization.load_pem_private_key((KEYS_DIR / f"{args.name}.key").read_bytes(), password=None)
    my_ip = my_address(args.server, port)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for label, payload, expected in signed_forgeries(args.name, my_ip, key, time.time()):
            s.sendto(payload, (args.server, port))
            print(f"{time.strftime('%H:%M:%S')} sent {label:28} expect: knock rejected from {my_ip}: {expected}")
            time.sleep(1.5)
    print("done: none of these may open SSH (try: ssh now should be refused)")


if __name__ == "__main__":
    main()

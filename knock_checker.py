"""Hide: checks signed one-time knocks and opens SSH for their sender. Role B.

A knock is one UDP packet from knock_client.py: the text
"name|address|time|nonce" followed by its 64-byte Ed25519 signature. It is
accepted only when all four checks pass (CLAUDE.md, Hide): signed by an
admin's public key in admin_keys/, sent within knock.max_age_seconds (at most
knock.max_future_skew ahead, and at least that long after this program
started, so a knock accepted before a restart can't be replayed), a nonce
never seen before, and the address in the text equals the packet's source.
Then firewall.allow_ssh lets that address reach SSH for knock.open_seconds.

Who uses this file (connection points, CLAUDE.md):
- capture.py (live only, through capture.send_knock) calls handle_knock(packet)
  for every UDP packet to knock.udp_port.
- rules.py (through rules.live_recently_knocked) calls recently_knocked(ip) when
  port 22 is tried in Hide or Fight back mode.
"""
import math
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from scapy.layers.inet import IP, UDP

import firewall




# Record the module start time to reject knocks from previous runs.
STARTED = time.time()

# Directory containing the authorized admins' public keys.
PUBLIC_DIR = Path(__file__).parent / "admin_keys"

# An Ed25519 signature is always 64 bytes long.
SIGNATURE_BYTES = 64





def load_public_keys(folder: Path = PUBLIC_DIR) -> dict:
    """Load the authorized admins' public keys into a dictionary"""

    # Find all .pub files and map each admin's name
    # to the public key loaded from the corresponding file.
    return {
        path.stem: serialization.load_pem_public_key(path.read_bytes())
        for path in sorted(folder.glob("*.pub"))
    }



class KnockChecker:


    def __init__(self, config: dict, public_keys: dict, started: float,
             clock=time.time, allow_ssh=firewall.allow_ssh, report=print):
        """Initialize the knock checker with configuration and dependencies."""

        # Load knock validity and SSH access durations
        self.max_age = config["knock"]["max_age_seconds"]
        self.max_future_skew = config["knock"]["max_future_skew"]
        self.open_seconds = config["knock"]["open_seconds"]

        # Store authorized public keys and program start time
        self.public_keys = public_keys
        self.started = started

        # Allow dependency injection for testing
        self.clock = clock
        self.allow_ssh = allow_ssh
        self.report = report

        # Map used nonces to their original timestamps
        self.nonces: dict[str, float] = {}

        # Map authorized IP addresses to their permission expiry times
        self.allowed: dict[str, float] = {}














    def handle(self, payload: bytes, source_ip: str) -> bool:
        """Validate a knock and grant temporary SSH access if accepted."""

        # Validate the knock using the current server time
        now = self.clock()
        reason = self.check(payload, source_ip, now)

        # Grant temporary SSH access only if all checks pass
        if reason is None:
            try:
                self.allow_ssh(source_ip, self.open_seconds)
            except firewall.FirewallError as error:
                reason = f"valid, but the firewall failed: {error}"

        # Reject the knock if validation or firewall update failed
        if reason is not None:
            self.report(f"knock rejected from {source_ip}: {reason}")
            return False

        # Track permission expiry for the scan detection logic
        self.allowed[source_ip] = now + self.open_seconds

        self.report(f"knock accepted from {source_ip}: SSH open for {self.open_seconds} s")
        return True




















    def check(self, payload: bytes, source_ip: str, now: float) -> str | None:
        """Return the rejection reason, or None if all checks pass"""

        # Separate the original message from the 64-byte signature
        message, signature = payload[:-SIGNATURE_BYTES], payload[-SIGNATURE_BYTES:]

        # Decode the message and extract its four fields
        try:
            name, ip, sent, nonce = message.decode().split("|")
            sent = float(sent)
        except ValueError:
            return "not a valid knock (bad format)"

        # Reject non-finite timestamps (NaN or infinity)
        if not math.isfinite(sent):
            return "not a valid knock (bad format)"

        # 1. Verify the signature using the admin's public key
        key = self.public_keys.get(name)
        if key is None:
            return f"unknown admin {name!r}"

        try:
            key.verify(signature, message)
        except InvalidSignature:
            return "bad signature (modified or not signed by this admin)"
            

        # 2. Validate the knock timestamp

        # Allow a small clock difference between the client and server
        if sent > now + self.max_future_skew:
            return f"time is in the future ({sent - now:.6f} s ahead of this machine's clock)"

        # Reject knocks older than the configured time limit
        if now - sent > self.max_age:
            return f"expired ({now - sent:.1f} s old, the limit is {self.max_age} s)"

        # Prevent replay of future-dated knocks accepted before a restart
        if sent < self.started + self.max_future_skew:
            return "signed before this program started"

        # 3. Ensure the signed IP matches the packet's source address
        if ip != source_ip:
            return f"the address in the knock ({ip}) is not the sender ({source_ip})"

        # 4. Remove nonces whose knocks are no longer valid
        self.nonces = {
            n: t for n, t in self.nonces.items()
            if now - t <= self.max_age
        }

        # Reject previously used nonces
        if nonce in self.nonces:
            return "nonce already used (replayed knock)"

        # Store the nonce only after all checks pass
        self.nonces[nonce] = sent
        return None












    def recently_knocked(self, ip: str) -> bool:
        """Check whether the IP has an unexpired knock permission"""
        return self.clock() < self.allowed.get(ip, 0)











# Shared checker instance, created on the first knock
_checker = None


def _default() -> KnockChecker:
    """Return the shared KnockChecker instance"""
    global _checker

    if _checker is None:
        # Import here to avoid a circular import with capture.py
        from capture import load_config

        # Load configuration and public keys only once
        _checker = KnockChecker(load_config(), load_public_keys(), STARTED)

    return _checker








def handle_knock(packet) -> None:
    """Process a knock packet received from capture.py"""

    # Extract the UDP payload and source IP for validation
    _default().handle(bytes(packet[UDP].payload), packet[IP].src)






def recently_knocked(ip: str) -> bool:
    """Check whether the IP has an unexpired knock permission."""

    # No permission exists before the first knock
    return _checker is not None and _checker.recently_knocked(ip)

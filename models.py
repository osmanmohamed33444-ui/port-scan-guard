"""Shared formats. Change them only after both of us agree (see CLAUDE.md)."""
from dataclasses import dataclass, field


@dataclass
class Incident:
    id: str                     # set by Role A when the incident starts: uuid5 of the card and the start time, .hex (a replay gives the same id)
    attacker_ip: str            # the real attacker, after unmasking
    attacker_mac: str           # the network card that sent the packets
    target_ip: str
    first_seen: float           # Unix time
    last_seen: float
    rules: list[str]            # e.g. ["R1", "R3"]
    scan_type: str              # "SYN", "CONNECT", "NULL", "FIN", "XMAS" or "UNKNOWN"
    ports_tried: int
    sample_ports: list[int]     # up to 10 examples
    severity: str               # "low", "medium" or "high"
    confirmed: bool             # high confidence: Fight back acts only on these
    explanation: str            # e.g. "R1: 46 different ports in 8 seconds"
    decoy_ips: list[str] = field(default_factory=list)
    spoofed: bool = False       # the claimed address belongs to another card
    action: str | None = None   # set by Role B, e.g. "blocked until 19:45"

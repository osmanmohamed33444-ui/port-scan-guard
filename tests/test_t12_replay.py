
import pytest
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether

import capture
import knock_checker
from tests.test_knock import ADMIN_IP, ATTACKER_IP, knock, lab  # noqa: F401  (lab is a fixture)

PROTECTED = "192.168.56.10"
KNOCK_PORT = 40000
HOST_MAC, KALI_MAC = "0a:00:27:00:00:00", "08:00:27:f6:ba:fa"


def frame(payload: bytes, src_ip: str, src_mac: str) -> Ether:
    """A knock frame as it comes off the wire (built, then read back from bytes)."""
    sent = (Ether(src=src_mac, dst="08:00:27:00:00:10") / IP(src=src_ip, dst=PROTECTED)
            / UDP(sport=50000, dport=KNOCK_PORT) / payload)
    return Ether(bytes(sent))


@pytest.fixture
def receive(monkeypatch, lab):  # noqa: F811
    """Feeds a frame to capture.parse with the real knock_checker.handle_knock."""
    monkeypatch.setattr(knock_checker, "_checker", lab)

    def receive_frame(packet):
        assert capture.parse(packet, PROTECTED, KNOCK_PORT, knock_checker.handle_knock) is None
    return receive_frame


def test_t12_exact_replay_is_rejected_reported_and_does_not_extend_ssh(lab, receive):  # noqa: F811
    original = knock(1099.0)                          # the admin's knock, signed at 1099
    receive(frame(original, ADMIN_IP, HOST_MAC))      # arrives at 1100
    assert lab.opened == [(ADMIN_IP, 30)]
    assert lab.lines == [f"knock accepted from {ADMIN_IP}: SSH open for 30 s"]

    lab.time.now = 1110.0                             # Kali replays the recorded bytes 10 s later,
    receive(frame(original, ADMIN_IP, KALI_MAC))      # with the admin's address as the source
    assert lab.lines[-1] == f"knock rejected from {ADMIN_IP}: nonce already used (replayed knock)"
    assert lab.opened == [(ADMIN_IP, 30)]             # the firewall was not called again

    lab.time.now = 1129.9                             # SSH permission still ends 30 s after the
    assert knock_checker.recently_knocked(ADMIN_IP)   # original knock, not after the replay
    lab.time.now = 1130.0
    assert not knock_checker.recently_knocked(ADMIN_IP)


def test_t12_replay_from_the_attackers_own_address_is_rejected(lab, receive):  # noqa: F811
    original = knock(1099.0)
    receive(frame(original, ADMIN_IP, HOST_MAC))
    lab.time.now = 1105.0
    receive(frame(original, ATTACKER_IP, KALI_MAC))
    assert lab.lines[-1] == (f"knock rejected from {ATTACKER_IP}: the address in the knock "
                             f"({ADMIN_IP}) is not the sender ({ATTACKER_IP})")
    assert lab.opened == [(ADMIN_IP, 30)]
    assert not knock_checker.recently_knocked(ATTACKER_IP)


def test_t12_late_replay_is_rejected_as_expired(lab, receive):  # noqa: F811
    original = knock(1099.0)
    receive(frame(original, ADMIN_IP, HOST_MAC))
    lab.time.now = 1140.0                             # 41 s after it was signed
    receive(frame(original, ADMIN_IP, KALI_MAC))
    assert lab.lines[-1] == f"knock rejected from {ADMIN_IP}: expired (41.0 s old, the limit is 30 s)"
    assert lab.opened == [(ADMIN_IP, 30)]


def test_t12_every_copy_is_rejected_not_only_the_first(lab, receive):  # noqa: F811
    original = knock(1099.0)
    receive(frame(original, ADMIN_IP, HOST_MAC))
    for second in (1101.0, 1102.0, 1103.0):
        lab.time.now = second
        receive(frame(original, ADMIN_IP, KALI_MAC))
    assert lab.lines[1:] == [f"knock rejected from {ADMIN_IP}: nonce already used (replayed knock)"] * 3
    assert lab.opened == [(ADMIN_IP, 30)]
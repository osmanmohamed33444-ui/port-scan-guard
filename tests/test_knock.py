"""B2: knock_client.py and knock_checker.py, with a fake clock and no firewall."""
import os

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from scapy.layers.inet import IP, UDP

import firewall
import knock_checker
import knock_client
from knock_checker import KnockChecker
from knock_client import build_knock

CONFIG = {"knock": {"udp_port": 40000, "max_age_seconds": 30, "max_future_skew": 2.0,
                    "open_seconds": 30}}
ADMIN_IP = "192.168.56.1"
ATTACKER_IP = "192.168.56.20"
STARTED = 1000.0                     # the program started at time 1000
ADMIN_KEY = Ed25519PrivateKey.generate()
OTHER_KEY = Ed25519PrivateKey.generate()


class Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture
def lab():
    """A checker that knows one admin, "mohammad", with a fake clock at time 1100."""
    clock = Clock(1100.0)
    opened, lines = [], []
    checker = KnockChecker(CONFIG, {"mohammad": ADMIN_KEY.public_key()}, STARTED,
                           clock=clock, allow_ssh=lambda ip, s: opened.append((ip, s)),
                           report=lines.append)
    checker.opened, checker.lines, checker.time = opened, lines, clock
    return checker


def knock(sent, name="mohammad", ip=ADMIN_IP, key=ADMIN_KEY):
    return build_knock(name, ip, key, sent)


def test_valid_knock_opens_ssh_for_open_seconds(lab):
    assert lab.handle(knock(1099.0), ADMIN_IP)
    assert lab.opened == [(ADMIN_IP, 30)]
    assert lab.lines == [f"knock accepted from {ADMIN_IP}: SSH open for 30 s"]
    assert lab.recently_knocked(ADMIN_IP)
    assert not lab.recently_knocked(ATTACKER_IP)


def test_permission_ends_after_open_seconds(lab):
    lab.handle(knock(1099.0), ADMIN_IP)
    lab.time.now = 1129.9
    assert lab.recently_knocked(ADMIN_IP)
    lab.time.now = 1130.0
    assert not lab.recently_knocked(ADMIN_IP)


def test_replayed_knock_is_rejected(lab):
    payload = knock(1099.0)
    assert lab.handle(payload, ADMIN_IP)
    assert not lab.handle(payload, ADMIN_IP)
    assert "nonce already used" in lab.lines[-1]
    assert len(lab.opened) == 1


def test_modified_address_breaks_the_signature(lab):
    payload = knock(1099.0, ip=ADMIN_IP).replace(ADMIN_IP.encode(), ATTACKER_IP.encode(), 1)
    assert not lab.handle(payload, ATTACKER_IP)
    assert "bad signature" in lab.lines[-1]


def test_wrong_key_is_rejected(lab):
    assert not lab.handle(knock(1099.0, key=OTHER_KEY), ADMIN_IP)
    assert "bad signature" in lab.lines[-1]


def test_unknown_admin_is_rejected(lab):
    assert not lab.handle(knock(1099.0, name="eve", key=OTHER_KEY), ADMIN_IP)
    assert "unknown admin 'eve'" in lab.lines[-1]


@pytest.mark.parametrize("payload", [b"", b"x" * 10, os.urandom(200), b"a|b|c|d" + bytes(64),
                                     b"mohammad|192.168.56.1|nan|ab" + bytes(64)])
def test_garbage_is_rejected(lab, payload):
    assert not lab.handle(payload, ADMIN_IP)
    assert "bad format" in lab.lines[-1] or "unknown admin" in lab.lines[-1]
    assert lab.opened == []


def test_address_must_match_the_sender(lab):
    assert not lab.handle(knock(1099.0, ip=ADMIN_IP), ATTACKER_IP)
    assert "is not the sender" in lab.lines[-1]
    assert lab.opened == []


def test_rejected_copy_does_not_use_up_the_nonce(lab):
    """Regression: a copy sent from another address must not spend the admin's knock."""
    payload = knock(1099.0, ip=ADMIN_IP)
    assert not lab.handle(payload, ATTACKER_IP)
    assert lab.handle(payload, ADMIN_IP)
    assert lab.opened == [(ADMIN_IP, 30)]


@pytest.mark.parametrize("signed, received", [(1100.0006, 1100.0008), (1100.9999, 1100.99995)])
def test_time_is_never_rounded_into_the_future(lab, signed, received):
    """Regression: with matching clocks, a knock received just after signing passes."""
    lab.time.now = received
    assert lab.handle(knock(signed), ADMIN_IP), lab.lines[-1]


@pytest.mark.parametrize("age, accepted", [(0.0, True), (30.0, True), (30.001, False), (31.0, False)])
def test_age_limit_boundary(lab, age, accepted):
    assert lab.handle(knock(1100.0 - age), ADMIN_IP) is accepted
    if not accepted:
        assert "expired" in lab.lines[-1]


@pytest.mark.parametrize("ahead", [0.001, 1.0, 1.9, 2.0])
def test_small_clock_skew_is_accepted(lab, ahead):
    assert lab.handle(knock(1100.0 + ahead), ADMIN_IP), lab.lines[-1]


@pytest.mark.parametrize("ahead", [2.1, 31.0])
def test_future_time_is_rejected_with_its_own_reason(lab, ahead):
    assert not lab.handle(knock(1100.0 + ahead), ADMIN_IP)
    assert "in the future" in lab.lines[-1]


def test_future_dated_knock_cannot_be_replayed(lab):
    payload = knock(1101.5)
    assert lab.handle(payload, ADMIN_IP)
    lab.time.now = 1120.0
    assert not lab.handle(payload, ADMIN_IP)
    assert "nonce already used" in lab.lines[-1]


def test_knock_signed_before_start_is_rejected(lab):
    """A restart forgets the nonces: a knock from before the start must not pass."""
    lab.time.now = 1010.0
    assert not lab.handle(knock(999.0), ADMIN_IP)          # 11 s old, but before the start
    assert "before this program started" in lab.lines[-1]
    assert lab.handle(knock(1002.0), ADMIN_IP)             # start + skew: fine


@pytest.mark.parametrize("sent", [1000.0, 1001.0, 1001.999])
def test_knock_in_the_first_skew_seconds_is_rejected(lab, sent):
    """The old program may have accepted a knock dated up to 2 s past its own
    clock, so after a restart at 1000 anything before 1002 could be a replay."""
    lab.time.now = 1001.5
    assert not lab.handle(knock(sent), ADMIN_IP)
    assert "before this program started" in lab.lines[-1]


def test_old_nonces_are_forgotten(lab):
    lab.handle(knock(1099.0), ADMIN_IP)
    lab.time.now = 1200.0
    lab.handle(knock(1199.0), ADMIN_IP)
    assert len(lab.nonces) == 1


def test_firewall_error_is_reported_not_raised(lab):
    def broken(ip, seconds):
        raise firewall.FirewallError("Firewall changes need root")
    lab.allow_ssh = broken
    assert not lab.handle(knock(1099.0), ADMIN_IP)
    assert "firewall failed" in lab.lines[-1]
    assert not lab.recently_knocked(ADMIN_IP)


def test_handle_knock_reads_the_scapy_packet(monkeypatch, lab):
    """The connection point: capture.py passes a whole Scapy packet."""
    monkeypatch.setattr(knock_checker, "_checker", lab)
    packet = IP(src=ADMIN_IP, dst="192.168.56.10") / UDP(sport=5555, dport=40000) / knock(1099.0)
    knock_checker.handle_knock(IP(bytes(packet)))
    assert lab.opened == [(ADMIN_IP, 30)]
    assert knock_checker.recently_knocked(ADMIN_IP)


def test_recently_knocked_is_false_before_any_knock(monkeypatch):
    monkeypatch.setattr(knock_checker, "_checker", None)
    assert knock_checker.recently_knocked(ADMIN_IP) is False


def test_new_key_writes_a_private_file_only_we_can_read(monkeypatch, tmp_path):
    monkeypatch.setattr(knock_client, "KEYS_DIR", tmp_path / "keys")
    monkeypatch.setattr(knock_client, "PUBLIC_DIR", tmp_path / "admin_keys")
    knock_client.new_key("mohammad")
    assert (tmp_path / "keys" / "mohammad.key").stat().st_mode & 0o777 == 0o600
    keys = knock_checker.load_public_keys(tmp_path / "admin_keys")
    assert list(keys) == ["mohammad"]
    with pytest.raises(SystemExit):              # never overwrite a key by accident
        knock_client.new_key("mohammad")

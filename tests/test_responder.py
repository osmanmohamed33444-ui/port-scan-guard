"""B4: responder.py (Fight back) with a fake firewall and a temporary database."""
import sqlite3

import pytest

import db
import firewall
import modes
import responder
from tests.test_db import sample

CONFIG = {"admin_ips": ["192.168.56.1"], "protected_ip": "192.168.56.10", "ssh_port": 22,
          "dashboard_port": 8000, "fight_back": {"block_minutes": 10, "allowlist": ["192.168.56.30"]}}
KALI = "192.168.56.20"
NOW = 1000.0


class FakeFirewall:
    """Stands in for firewall.py: records every call; fail=True makes each call raise."""

    def __init__(self, monkeypatch):
        self.calls = []
        self.fail = False
        for name in ("load", "set_hide", "block", "unblock"):
            monkeypatch.setattr(firewall, name, self._recorder(name))

    def _recorder(self, name):
        def call(*args):
            if self.fail:
                raise firewall.FirewallError("nft failed: test")
            self.calls.append((name, *args) if name != "load" else (name,))
        return call


@pytest.fixture
def fw(monkeypatch, tmp_path):
    """A fresh database, the fake firewall, the settings above, and Fight back mode."""
    monkeypatch.setattr(db, "PATH", tmp_path / "incidents.db")
    monkeypatch.setattr(modes, "_current", "fight")
    responder.configure(CONFIG)
    return FakeFirewall(monkeypatch)


def action(incident_id="a" * 32):
    return next(i.action for i in db.incidents() if i.id == incident_id)


def published(**changes):
    """An incident as main.py hands it over: saved first, then given to the responder."""
    incident = sample(**changes)
    db.save_incident(incident)
    return incident


# --- when to block ---

def test_confirmed_incident_in_fight_is_blocked_for_block_minutes(fw):
    responder.on_incident(published(), now=NOW)
    assert fw.calls == [("block", KALI, 600)]
    (block,) = db.active_blocks(NOW)
    assert (block["ip"], block["incident_id"], block["started"], block["expires"]) == (KALI, "a" * 32, NOW, NOW + 600)
    assert action().startswith("blocked until ")


@pytest.mark.parametrize("mode", ["watch", "hide"])
def test_no_block_outside_fight(fw, monkeypatch, mode):
    monkeypatch.setattr(modes, "_current", mode)
    responder.on_incident(published(), now=NOW)
    assert fw.calls == [] and db.active_blocks(NOW) == [] and action() is None


def test_unconfirmed_incident_is_never_blocked(fw):
    responder.on_incident(published(confirmed=False), now=NOW)
    assert fw.calls == [] and action() is None


# --- never block these (safety rules) ---

@pytest.mark.parametrize("ip, why", [
    ("unknown", "no real attacker address"),
    ("192.168.56.1", "allowlisted"),          # admin_ips
    ("192.168.56.30", "allowlisted"),         # fight_back.allowlist
    ("192.168.56.10", "allowlisted"),         # this machine
])
def test_never_blocked_addresses_get_an_action_but_no_block(fw, ip, why):
    responder.on_incident(published(attacker_ip=ip), now=NOW)
    assert fw.calls == [] and db.active_blocks(NOW) == []
    assert action().startswith("not blocked: ") and why in action()


def test_a_decoy_address_is_never_blocked(fw):
    responder.on_incident(published(decoy_ips=[KALI, "10.0.0.1"]), now=NOW)
    assert fw.calls == [] and "decoy" in action()


def test_the_real_attacker_behind_decoys_is_blocked_alone(fw):
    responder.on_incident(published(decoy_ips=["10.0.0.1", "10.0.0.2"]), now=NOW)
    assert fw.calls == [("block", KALI, 600)]


def test_allowlist_is_optional_in_config(fw):
    responder.configure({**CONFIG, "fight_back": {"block_minutes": 10}})     # config.yaml without D3
    responder.on_incident(published(attacker_ip="192.168.56.30"), now=NOW)
    assert fw.calls == [("block", "192.168.56.30", 600)]


# --- one successful block per incident (D6) ---

def test_updates_while_blocked_never_extend_the_block(fw):
    responder.on_incident(published(), now=NOW)
    responder.on_incident(published(last_seen=NOW + 30), now=NOW + 40)   # still scanning, still blocked
    assert fw.calls == [("block", KALI, 600)]


def test_normal_traffic_after_expiry_never_blocks_again(fw):
    """Regression (live T15): Kali's curl to the website after its block expired re-blocked it."""
    responder.on_incident(published(last_seen=NOW), now=NOW)
    responder.on_incident(published(last_seen=NOW + 650), now=NOW + 655)    # one curl after the expiry
    assert fw.calls == [("block", KALI, 600)]


def test_a_new_scan_by_the_same_incident_is_not_blocked_again(fw):
    """The known limit of D6: Role A gives no field that tells a new scan from
    normal traffic, so the same incident is never blocked twice in one run."""
    responder.on_incident(published(last_seen=NOW), now=NOW)
    responder.on_incident(published(last_seen=NOW + 700, ports_tried=1000), now=NOW + 705)
    assert fw.calls == [("block", KALI, 600)]


def test_never_blocked_again_after_an_admin_unblock(fw):
    responder.on_incident(published(last_seen=NOW), now=NOW)
    responder.unblock(KALI, now=NOW + 10)
    responder.on_incident(published(last_seen=NOW + 20, ports_tried=500), now=NOW + 30)
    assert fw.calls == [("block", KALI, 600), ("unblock", KALI)]


def test_never_blocked_again_after_leaving_fight_and_coming_back(fw):
    responder.on_incident(published(last_seen=NOW), now=NOW)
    responder.clear_all("left Fight back mode", now=NOW + 10)
    responder.on_incident(published(last_seen=NOW + 25, ports_tried=500), now=NOW + 30)
    assert fw.calls == [("block", KALI, 600), ("unblock", KALI)]


def test_a_new_incident_of_the_same_address_can_be_blocked_after_the_old_block_ended(fw):
    """E.g. the next program run: Role A starts new incidents, with new ids."""
    responder.on_incident(published(last_seen=NOW), now=NOW)
    responder.on_incident(published(id="b" * 32, last_seen=NOW + 700), now=NOW + 700)
    assert fw.calls == [("block", KALI, 600), ("block", KALI, 600)]
    assert db.active_blocks(NOW + 700)[0]["incident_id"] == "b" * 32


def test_another_incident_of_a_blocked_address_does_not_extend_it(fw):
    responder.on_incident(published(), now=NOW)
    other = published(id="b" * 32)
    responder.on_incident(other, now=NOW + 60)
    assert fw.calls == [("block", KALI, 600)]
    assert action("b" * 32).startswith("not blocked again: ")


def test_firewall_failure_is_shown_and_saves_no_block(fw):
    fw.fail = True
    responder.on_incident(published(), now=NOW)            # must not raise into Role A's publish
    assert db.active_blocks(NOW) == [] and action().startswith("block failed: ")
    assert db.last_block("a" * 32)["removed_reason"] == "block failed"


def test_after_a_failed_block_new_activity_tries_again(fw):
    fw.fail = True
    responder.on_incident(published(last_seen=NOW), now=NOW)
    fw.fail = False
    responder.on_incident(published(last_seen=NOW + 15), now=NOW + 20)
    assert fw.calls == [("block", KALI, 600)] and len(db.active_blocks(NOW + 20)) == 1


def test_database_error_blocks_nothing_and_never_raises(fw, monkeypatch):
    """The row is written before the firewall, so no block exists that the dashboard can't list."""
    def broken(*args):
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(db, "add_block", broken)
    responder.on_incident(published(), now=NOW)            # must not raise into Role A's publish
    assert fw.calls == []


# --- unblock, clear_all, restore ---

def test_unblock_ends_the_block_everywhere(fw):
    responder.on_incident(published(), now=NOW)
    assert responder.unblock(KALI, now=NOW + 10) == f"unblocked {KALI}"
    assert fw.calls[-1] == ("unblock", KALI)
    assert db.active_blocks(NOW + 10) == []
    assert "ended at" in action() and "unblocked by admin" in action()


def test_unblock_of_an_address_not_blocked_says_so(fw):
    assert responder.unblock(KALI, now=NOW) == f"{KALI} was not blocked"


def test_unblock_refuses_a_bad_address(fw):
    with pytest.raises(ValueError):
        responder.unblock("192.168.56.20; flush ruleset", now=NOW)
    assert fw.calls == []


def test_unblock_keeps_the_block_in_the_database_if_the_firewall_fails(fw):
    responder.on_incident(published(), now=NOW)
    fw.fail = True
    with pytest.raises(firewall.FirewallError):
        responder.unblock(KALI, now=NOW + 10)
    assert len(db.active_blocks(NOW + 10)) == 1             # still true: the firewall still blocks


def test_clear_all_ends_every_block(fw):
    responder.on_incident(published(), now=NOW)
    responder.on_incident(published(id="b" * 32, attacker_ip="192.168.56.21"), now=NOW)
    responder.clear_all("left Fight back mode", now=NOW + 5)
    assert db.active_blocks(NOW + 5) == []
    assert sorted(call for call in fw.calls if call[0] == "unblock") == [
        ("unblock", KALI), ("unblock", "192.168.56.21")]


def test_restore_in_fight_gives_back_only_the_remaining_time(fw):
    db.add_block(KALI, "a" * 32, NOW, NOW + 600)
    db.add_block("192.168.56.21", None, NOW - 900, NOW - 300)        # already expired
    responder.restore("fight", now=NOW + 100)
    assert fw.calls == [("block", KALI, 500)]


def test_restore_never_blocks_an_address_that_is_now_allowlisted(fw):
    db.add_block("192.168.56.30", None, NOW, NOW + 600)               # in fight_back.allowlist now
    db.add_block(KALI, "a" * 32, NOW, NOW + 600)
    responder.restore("fight", now=NOW + 100)
    assert fw.calls == [("block", KALI, 500)]
    assert [b["ip"] for b in db.active_blocks(NOW + 100)] == [KALI]


def test_restore_outside_fight_ends_the_blocks(fw):
    db.add_block(KALI, "a" * 32, NOW, NOW + 600)
    responder.restore("hide", now=NOW + 100)
    assert fw.calls == [] and db.active_blocks(NOW + 100) == []

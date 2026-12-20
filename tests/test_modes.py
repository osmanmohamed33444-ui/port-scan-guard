"""B4: modes.py (the mode switch and the dashboard's requests), with a fake firewall."""
import sqlite3

import pytest

import db
import firewall
import modes
import responder
from tests.test_db import sample
from tests.test_responder import CONFIG, KALI, NOW, FakeFirewall


@pytest.fixture
def fw(monkeypatch, tmp_path):
    monkeypatch.setattr(db, "PATH", tmp_path / "incidents.db")
    monkeypatch.setattr(modes, "_current", "watch")
    fake = FakeFirewall(monkeypatch)
    modes.start(CONFIG, now=NOW)
    fake.calls.clear()
    return fake


def test_default_is_watch_and_nothing_is_saved_yet(fw):
    assert modes.current() == "watch" and db.current_mode() == "watch"


@pytest.mark.parametrize("mode, hidden", [("hide", True), ("fight", True)])
def test_hide_and_fight_both_hide_ssh(fw, mode, hidden):
    assert modes.set_mode(mode, now=NOW) == f"switched to {mode}"
    assert fw.calls == [("set_hide", hidden, 22)]
    assert modes.current() == mode and db.current_mode() == mode


def test_watch_shows_ssh_again(fw):
    modes.set_mode("hide", now=NOW)
    modes.set_mode("watch", now=NOW + 1)
    assert fw.calls == [("set_hide", True, 22), ("set_hide", False, 22)]


def test_same_mode_again_changes_nothing(fw):
    assert modes.set_mode("watch", now=NOW) == "already in watch"
    assert fw.calls == []


def test_unknown_mode_is_refused(fw):
    with pytest.raises(ValueError):
        modes.set_mode("attack", now=NOW)
    assert fw.calls == [] and modes.current() == "watch"


def test_firewall_failure_keeps_the_old_mode_and_reports_it(fw):
    fw.fail = True
    with pytest.raises(firewall.FirewallError):
        modes.set_mode("hide", now=NOW)
    assert modes.current() == "watch" and db.current_mode() == "watch"
    assert db.status()["firewall"]["ok"] is False


def fight_with_a_block(fw):
    modes.set_mode("fight", now=NOW)
    db.save_incident(sample())
    responder.on_incident(sample(), now=NOW)
    fw.calls.clear()


def test_leaving_fight_ends_the_blocks_before_switching(fw):
    fight_with_a_block(fw)
    assert modes.set_mode("hide", now=NOW + 5) == "switched to hide"
    assert fw.calls == [("unblock", KALI), ("set_hide", True, 22)]
    assert db.active_blocks(NOW + 5) == []
    assert "left Fight back mode" in db.incidents()[0].action


def test_if_the_blocks_cant_end_the_mode_stays_fight_and_the_request_fails(fw):
    """Review finding 2 and 3: never report Watch while a block is active, never ok=True."""
    fight_with_a_block(fw)
    fw.fail = True
    db.add_request("mode", "watch", when=NOW + 5)
    modes.handle_requests(now=NOW + 6)
    (request, *_) = db.recent_requests()
    assert request["ok"] == 0 and "nft failed" in request["result"]
    assert modes.current() == "fight" and db.current_mode() == "fight"
    assert len(db.active_blocks(NOW + 6)) == 1                     # still true: the firewall still blocks
    assert db.status()["firewall"]["ok"] is False


def test_if_ssh_cant_be_shown_after_the_blocks_ended_the_mode_stays_fight(fw, monkeypatch):
    fight_with_a_block(fw)

    def set_hide_fails(on, port):
        raise firewall.FirewallError("nft failed: test")
    monkeypatch.setattr(firewall, "set_hide", set_hide_fails)
    with pytest.raises(firewall.FirewallError):
        modes.set_mode("watch", now=NOW + 5)
    assert modes.current() == "fight" and db.active_blocks(NOW + 5) == []


def test_the_switch_holds_the_responder_lock(fw, monkeypatch):
    """So on_incident (capture thread) can't add a block between ending the blocks and the switch."""
    fight_with_a_block(fw)
    held = []
    monkeypatch.setattr(firewall, "set_hide", lambda on, port: held.append(responder.lock._is_owned()))
    modes.set_mode("watch", now=NOW + 5)
    assert held == [True]


# --- start ---

def test_start_loads_the_rules_and_restores_the_saved_mode(fw, monkeypatch):
    modes.set_mode("hide", now=NOW)
    monkeypatch.setattr(modes, "_current", "watch")          # as in a new program
    fw.calls.clear()
    modes.start(CONFIG, now=NOW + 60)
    assert fw.calls == [("load",), ("set_hide", True, 22)]
    assert modes.current() == "hide"
    assert db.status()["firewall"] == {"ok": True, "message": "rules loaded (mode hide)", "updated": NOW + 60}


def test_start_in_fight_restores_the_blocks(fw, monkeypatch):
    modes.set_mode("fight", now=NOW)
    db.add_block(KALI, "a" * 32, NOW, NOW + 600)
    monkeypatch.setattr(modes, "_current", "watch")
    fw.calls.clear()
    modes.start(CONFIG, now=NOW + 100)
    assert fw.calls == [("load",), ("set_hide", True, 22), ("block", KALI, 500)]


def test_start_without_root_reports_the_error(fw):
    fw.fail = True
    with pytest.raises(firewall.FirewallError):
        modes.start(CONFIG, now=NOW)
    assert db.status()["firewall"]["ok"] is False


def test_start_cancels_requests_made_while_main_was_not_running(fw):
    db.add_request("mode", "fight", when=NOW)
    modes.start(CONFIG, now=NOW + 60)
    modes.handle_requests(now=NOW + 61)
    assert modes.current() == "watch" and fw.calls == [("load",), ("set_hide", False, 22)]
    (request,) = db.recent_requests()
    assert request["ok"] == 0 and "not running" in request["result"]


# --- requests from the dashboard ---

def test_requests_are_applied_in_order_with_their_results(fw):
    db.add_request("mode", "hide", when=NOW)
    db.add_request("mode", "fight", when=NOW + 1)
    db.add_request("unblock", KALI, when=NOW + 2)
    modes.handle_requests(now=NOW + 3)
    assert modes.current() == "fight"
    assert [(r["ok"], r["result"]) for r in reversed(db.recent_requests())] == [
        (1, "switched to hide"), (1, "switched to fight"), (1, f"{KALI} was not blocked")]
    assert db.pending_requests() == []


def test_a_failed_request_says_why_and_the_next_one_still_runs(fw):
    db.add_request("unblock", "not-an-address", when=NOW)
    db.add_request("mode", "hide", when=NOW + 1)
    modes.handle_requests(now=NOW + 2)
    failed, done = reversed(db.recent_requests())
    assert failed["ok"] == 0 and "not an IPv4 address" in failed["result"]
    assert done["ok"] == 1 and modes.current() == "hide"


def test_a_firewall_failure_fails_the_request(fw):
    db.add_request("mode", "hide", when=NOW)
    fw.fail = True
    modes.handle_requests(now=NOW + 1)
    (request,) = db.recent_requests()
    assert request["ok"] == 0 and "nft failed" in request["result"]
    assert modes.current() == "watch"


def test_a_database_error_after_unblock_leaves_the_request_pending_for_a_retry(fw, monkeypatch):
    """The firewall already unblocked; the request is not marked done, so the
    next round (serve_requests, 1 s later) unblocks again (harmless) and ends the row."""
    fight_with_a_block(fw)
    real_remove = db.remove_block

    def broken(*args):
        raise sqlite3.OperationalError("database is locked")
    db.add_request("unblock", KALI, when=NOW + 5)
    monkeypatch.setattr(db, "remove_block", broken)
    with pytest.raises(sqlite3.OperationalError):
        modes.handle_requests(now=NOW + 6)                 # serve_requests prints this and goes on
    assert len(db.pending_requests()) == 1
    monkeypatch.setattr(db, "remove_block", real_remove)
    modes.handle_requests(now=NOW + 7)
    assert db.pending_requests() == [] and db.active_blocks(NOW + 7) == []
    assert fw.calls == [("unblock", KALI), ("unblock", KALI)]
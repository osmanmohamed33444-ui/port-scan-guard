"""B3: dashboard/app.py with FastAPI's test client and a temporary database."""
import pytest
from fastapi.testclient import TestClient

import db
from dashboard import app as dashboard
from tests.test_db import sample

ADMIN = ("192.168.56.1", 50000)


@pytest.fixture(autouse=True)
def temporary_database(monkeypatch, tmp_path):
    monkeypatch.setattr(db, "PATH", tmp_path / "incidents.db")


def get(path, client=ADMIN):
    return TestClient(dashboard.app, client=client).get(path)


def test_only_admin_ips_get_in():
    assert get("/api/state", client=("192.168.56.20", 50000)).status_code == 403
    assert get("/", client=("192.168.56.20", 50000)).status_code == 403
    assert get("/api/state").status_code == 200
    assert "port-scan-guard" in get("/").text


def test_state_has_incidents_blocks_and_mode():
    db.save_incident(sample(decoy_ips=["10.0.0.1"]))
    db.add_block("192.168.56.20", "a" * 32, 0, 10**12)
    db.add_mode_change("fight")
    state = get("/api/state").json()
    assert state["mode"] == "fight"
    assert state["incidents"][0]["decoy_ips"] == ["10.0.0.1"]
    assert state["blocks"][0]["ip"] == "192.168.56.20"


def test_nothing_reported_is_not_ok():
    state = get("/api/state").json()
    assert state["ok"] is False
    assert [line["text"] for line in state["health"]] == [
        "detector not running (it never reported)", "firewall rules not loaded"]


def test_ok_only_when_both_parts_reported_ok():
    db.set_status("detector", True, "capturing on enp0s8")
    db.set_status("firewall", True, "rules loaded")
    assert get("/api/state").json()["ok"] is True


def test_old_heartbeat_means_not_running(monkeypatch):
    db.set_status("detector", True, "capturing on enp0s8", when=1000.0)
    db.set_status("firewall", True, "rules loaded", when=1000.0)
    lines = dashboard.health(db.status(), now=1000.0 + dashboard.STALE_SECONDS + 1)
    assert lines[0] == {"part": "detector", "ok": False, "text": "detector not running (last report 11 s ago)"}
    assert lines[1]["ok"] is True


def test_reported_errors_are_shown():
    db.set_status("detector", False, "Live capture needs root: sudo .venv/bin/python main.py")
    db.set_status("firewall", False, "Firewall changes need root")
    state = get("/api/state").json()
    assert state["ok"] is False
    assert "needs root" in state["health"][0]["text"]
    assert "need root" in state["health"][1]["text"]


def test_unreadable_database_is_an_error_not_a_crash(monkeypatch, tmp_path):
    monkeypatch.setattr(db, "PATH", tmp_path)            # a folder, not a database file
    state = get("/api/state").json()
    assert state["ok"] is False and state["health"][0]["part"] == "database"


def test_page_puts_values_in_as_text_only():
    html = (dashboard.HERE / "index.html").read_text()
    assert "innerHTML" not in html and "textContent" in html


# --- B4: the mode switch and Unblock buttons only write requests ---

def post(path, body, client=ADMIN, **kwargs):
    return TestClient(dashboard.app, client=client).post(path, json=body, **kwargs)


def test_mode_button_writes_a_request_and_changes_nothing_else():
    answer = post("/api/mode", {"mode": "hide"})
    assert answer.status_code == 200
    (request,) = db.pending_requests()
    assert (request["kind"], request["value"]) == ("mode", "hide")
    assert db.current_mode() == "watch"                  # only main.py switches, after the firewall did


def test_unblock_button_writes_a_request():
    assert post("/api/unblock", {"ip": "192.168.56.20"}).status_code == 200
    assert [(r["kind"], r["value"]) for r in db.pending_requests()] == [("unblock", "192.168.56.20")]


def test_reset_button_writes_a_request_and_changes_nothing_else():
    """It takes no body: a reset always clears every machine, and never the firewall."""
    assert post("/api/reset", {}).status_code == 200
    assert [(r["kind"], r["value"]) for r in db.pending_requests()] == [("reset", "detector")]
    assert db.current_mode() == "watch"


def test_reset_is_for_admins_only():
    assert post("/api/reset", {}, client=("192.168.56.20", 50000)).status_code == 403
    assert db.pending_requests() == []


@pytest.mark.parametrize("path, body", [
    ("/api/mode", {"mode": "attack"}),
    ("/api/mode", {}),
    ("/api/unblock", {"ip": "unknown"}),
    ("/api/unblock", {"ip": "192.168.56.20; flush ruleset"}),
    ("/api/unblock", {"ip": "::1"}),
])
def test_bad_values_are_refused_before_the_database(path, body):
    assert post(path, body).status_code == 422
    assert db.pending_requests() == []


def test_buttons_are_for_admins_only():
    assert post("/api/mode", {"mode": "watch"}, client=("192.168.56.20", 50000)).status_code == 403
    assert db.pending_requests() == []


def test_a_form_from_another_site_cannot_press_a_button():
    """A cross-site form can send text/plain or form data, never JSON without the browser asking first."""
    client = TestClient(dashboard.app, client=ADMIN)
    answer = client.post("/api/mode", content='{"mode": "watch"}', headers={"Content-Type": "text/plain"})
    assert answer.status_code == 422 and db.pending_requests() == []


def test_state_shows_the_newest_requests():
    post("/api/mode", {"mode": "fight"})
    (request,) = get("/api/state").json()["requests"]
    assert (request["value"], request["done"]) == ("fight", None)

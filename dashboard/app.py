"""FastAPI app for the dashboard. Role B.

Runs as its own program, next to main.py, and reads what main.py saves in the
database (db.py), so a busy or stopped detector never freezes the page:
    .venv/bin/uvicorn dashboard.app:app --host 192.168.56.10 --port 8000

Five addresses:
- GET  /             the page (index.html), which asks for /api/state every 2 seconds
- GET  /api/state    everything the page shows, as JSON
- POST /api/mode     switch the mode
- POST /api/unblock  end a block
- POST /api/reset    clear the detector's memory
The three POSTs change nothing themselves: each writes a request row
(db.add_request), which main.py applies within about a second
(modes.serve_requests), because only main.py runs as root.

Only admin_ips may use it. The firewall (guard.nft) already drops everyone
else; the check below holds even when the firewall rules are not loaded.

Status is never a fake "OK": the page shows OK only when the detector
reported in the last dashboard.stale_seconds and the firewall reported that
its rules are loaded. A missing, old or failed report is shown as an error.
"""
import sqlite3
import time
from dataclasses import asdict
from pathlib import Path

import yaml
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse

import db
from ipaddress import IPv4Address
from typing import Literal
from pydantic import BaseModel








# Locate the dashboard directory
HERE = Path(__file__).parent

# Load the configuration from the project root
with open(HERE.parent / "config.yaml") as f:
    CONFIG = yaml.safe_load(f)

# IP addresses authorized to access the dashboard
ADMIN_IPS = set(CONFIG["admin_ips"])

# Maximum allowed time without a detector heartbeat
STALE_SECONDS = CONFIG["dashboard"]["stale_seconds"]



# Create the dashboard application and disable
# unnecessary automatic API documentation endpoints.
app = FastAPI(
    title="port-scan-guard",
    docs_url=None,
    redoc_url=None,
    openapi_url=None
)



@app.middleware("http")
async def admins_only(request: Request, call_next):
    """Restrict dashboard access to authorized admin IPs"""

    # Reject requests from unauthorized or unknown clients
    if request.client is None or request.client.host not in ADMIN_IPS:
        return JSONResponse(
            {"detail": "forbidden"},
            status_code=403
        )

    # Forward authorized requests to the next handler
    return await call_next(request)




@app.get("/")
def page():
    """Serve the dashboard HTML page"""
    return FileResponse(HERE / "index.html")




def health(reports: dict, now: float) -> list[dict]:
    """Build the health status of the detector and firewall"""

    lines = []

    # --- Detector status ---
    detector = reports.get("detector")

    # The detector has never reported its status
    if detector is None:
        lines.append({
            "part": "detector",
            "ok": False,
            "text": "detector not running (it never reported)"
        })

    # The detector reported an error
    elif not detector["ok"]:
        lines.append({
            "part": "detector",
            "ok": False,
            "text": detector["message"]
        })

    # The detector's last heartbeat is too old.
    elif now - detector["updated"] > STALE_SECONDS:
        lines.append({
            "part": "detector",
            "ok": False,
            "text": f"detector not running (last report {now - detector['updated']:.0f} s ago)"
        })

    # The detector reported a healthy status recently.
    else:
        lines.append({
            "part": "detector",
            "ok": True,
            "text": detector["message"]
        })



    # --- Firewall status ---
    firewall = reports.get("firewall")

    # The firewall has never reported its status.
    if firewall is None:
        lines.append({
            "part": "firewall",
            "ok": False,
            "text": "firewall rules not loaded"
        })

    # Use the firewall's last reported status.
    else:
        lines.append({
            "part": "firewall",
            "ok": firewall["ok"],
            "text": firewall["message"]
        })

    return lines





@app.get("/api/state")
def state():
    """Return the current dashboard state as JSON."""

    now = time.time()

    try:
        # Collect system health and current protection mode.
        lines = health(db.status(), now)
        mode = db.current_mode()

        # Convert incidents into dictionaries for JSON serialization.
        incidents = [asdict(incident) for incident in db.incidents()]

        # Retrieve all currently active blocks.
        blocks = db.active_blocks(now)

        # B4: Retrieve the latest admin requests and their status.
        requests = db.recent_requests()

    except sqlite3.Error as error:
        # Report database errors instead of failing the request.
        lines = [{
            "part": "database",
            "ok": False,
            "text": f"cannot read the database: {error}"
        }]

        # B4: Include an empty requests list on database failure.
        mode, incidents, blocks, requests = None, [], [], []

    # Return all information required by the dashboard.
    return {
        "time": now,
        "ok": all(line["ok"] for line in lines),
        "health": lines,
        "mode": mode,
        "incidents": incidents,
        "blocks": blocks,

        # B4: Include admin requests in the dashboard response.
        "requests": requests
    }


# -------------------- B4 --------------------

class ModeRequest(BaseModel):
    # Accept only the three supported protection modes.
    mode: Literal["watch", "hide", "fight"]


class UnblockRequest(BaseModel):
    # Accept only valid IPv4 addresses.
    ip: IPv4Address


def _request(kind: str, value: str):
    try:
        # Save the admin request and return its ID.
        return {"request": db.add_request(kind, value)}

    except sqlite3.Error as error:
        # Report database write failures to the dashboard.
        return JSONResponse(
            {"detail": f"cannot write the database: {error}"},
            status_code=503
        )


@app.post("/api/mode")
def request_mode(body: ModeRequest):
    # Queue a request to change the protection mode.
    return _request("mode", body.mode)


@app.post("/api/unblock")
def request_unblock(body: UnblockRequest):
    # Queue a request to remove an IP block.
    return _request("unblock", str(body.ip))


@app.post("/api/reset")
def request_reset():
    # Queue a request to clear the detector's working memory. It takes no body:
    # a reset always clears every machine, and never touches the firewall.
    return _request("reset", "detector")
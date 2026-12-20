# port-scan-guard

Port Scan Detection and Defense System: a mini-project for BGU "Topics in Network Security"
by Mohamed Osman and Mohammed Egbaria. CLAUDE.md describes the design, the file layout
and the shared formats.

## Run

    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt
    python -m pytest

## Running the system

Two programs run side by side and share `data/incidents.db`.

Live detection and defense, as root:

    sudo .venv/bin/python main.py

The dashboard, as your normal user (never as root). Only admin_ips may open it:

    .venv/bin/uvicorn dashboard.app:app --host 192.168.56.10 --port 8000

On a recording instead, no root needed:

    python main.py --replay recordings/t3_syn.pcap [--mode watch|hide|fight]

Stop either one with Ctrl+C, never Ctrl+Z: Ctrl+Z leaves the program alive but frozen.
A frozen main.py detects nothing and applies no dashboard clicks, and the dashboard reports
"detector not running" once its last report is older than dashboard.stale_seconds. A frozen
dashboard still holds port 8000, so starting another one fails with "address already in use".
If a terminal says "Stopped", bring it back with fg and then press Ctrl+C.

First-time setup: db.py creates `data/` the first time the database is opened, so whichever
program gets there first owns it. If `sudo main.py` runs first, `data/` belongs to root and the
dashboard cannot write a mode switch or an Unblock. Fix it once:

    sudo chown -R $USER:$USER data

## Role B status (2026-12-20)

B1–B4 are implemented. The final validation reported 418 passing automated tests (one warning) and 18 passing practical checks. See `docs/results.md` for the Role B summary and `docs/progress.md` for remaining submission tasks.

A confirmed incident can receive only one successful automatic block. Expiry, manual Unblock, leaving Fight back, or restart do not authorize another automatic block for that same incident. Failed block attempts may be retried; a new confirmed incident is eligible independently.

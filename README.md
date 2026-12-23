# port-scan-guard

Port Scan Detection and Defense System: a mini-project for BGU "Topics in Network Security"
by Mohamed Osman and Mohammed Egbaria. CLAUDE.md describes the design, the file layout
and the shared formats.

## Documentation

| File | What it holds |
|---|---|
| `docs/report.md` | What was built: how a packet becomes an incident and a response, what each file does, the decisions, and the limits |
| `docs/report.pdf` | The same report as a PDF to hand in, with a contents page and the path of one packet drawn as a diagram |
| `docs/results.md` | Every measured number (tests T1 to T21), and what the measurements cannot show |
| `docs/test-report.pdf` | The live test run of 21 December: each test's goal, how it was run, and its result |
| `docs/presentation.md` | The slide plan, the live demo runbook, the fallbacks and the rehearsal checklist |
| `docs/presentation.pptx` | The deck itself, 25 slides, with the speaker notes in the notes pane |
| `docs/work-plan.md` | What was planned, and why |
| `docs/progress.md` | What was built when, and the decisions along the way |
| `recordings/README.md` | What each saved recording contains and its expected result |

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

B1–B5 are implemented and pushed (7175fe6). The final validation reported 418 passing automated tests (one warning) and 18 passing practical checks. See `docs/results.md` for the Role B summary and `docs/progress.md` for remaining submission tasks.

A confirmed incident can receive only one successful automatic block. Expiry, manual Unblock, leaving Fight back, or restart do not authorize another automatic block for that same incident. Failed block attempts may be retried; a new confirmed incident is eligible independently.

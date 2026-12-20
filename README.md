# port-scan-guard

Port Scan Detection and Defense System: a mini-project for BGU "Topics in Network Security"
by Mohamed Osman and Mohammed Egbaria. CLAUDE.md describes the design, the file layout
and the shared formats.

## Run

    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt
    python -m pytest

## Role B status (2026-12-20)

B1–B4 are implemented. The final validation reported 418 passing automated tests (one warning) and 18 passing practical checks. See `docs/results.md` for the Role B summary and `docs/progress.md` for remaining submission tasks.

A confirmed incident can receive only one successful automatic block. Expiry, manual Unblock, leaving Fight back, or restart do not authorize another automatic block for that same incident. Failed block attempts may be retried; a new confirmed incident is eligible independently.

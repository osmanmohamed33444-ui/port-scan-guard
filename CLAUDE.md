# port-scan-guard

BGU "Topics in Network Security" mini-project by Mohamed Osman and Mohammed Egbaria.
One Python program protects one Linux computer (this Ubuntu VM) against port scans, in three modes:
- Watch: detect scans (rules R1 to R3), label the scan type, unmask decoys, raise alerts.
- Hide: SSH (port 22) looks closed to everyone; it opens for 30 seconds only for an admin who sends a signed one-time knock.
- Fight back: block a confirmed attacker's real address for 10 minutes; never decoys or allowlisted addresses.

## Lab
- This machine: Ubuntu VM, 192.168.56.10, lab network card enp0s8. Lab website on 8080, SSH on 22.
- Attacker for tests: Kali VM, 192.168.56.20. Admin: the Windows host, 192.168.56.1.
- Send scans and test traffic only to 192.168.56.0/24, never anywhere else.

## Files and owners (A = detection, B = defense and control)
- Both: main.py (connects the parts), config.yaml (all settings), models.py (shared formats), tools/, tests/, recordings/ (saved .pcap files)
- A: capture.py, replay.py, tracker.py, rules.py, unmask.py, alerts.py
- B: firewall.py, guard.nft, modes.py, knock_checker.py, knock_client.py, responder.py, db.py, dashboard/

## Shared formats: change only after both of us agree
- models.Incident is the one format both roles depend on.
- alerts.publish(incident) runs whenever an incident starts or changes; main.py connects it to db.save_incident(incident), which saves or updates by id, and to responder.on_incident(incident).
- capture.py passes every UDP packet to port 40000 to knock_checker.handle_knock(packet).
- modes.current() returns "watch", "hide" or "fight"; knock_checker.recently_knocked(ip) returns True or False. In Hide mode, rules.py treats a port-22 attempt without a recent knock as a strong scan signal.
- Only firewall.py runs nft commands. Only admin_ips from config.yaml may reach the dashboard.

## Detection rules
- R1: 15 or more different ports from one source within 10 seconds.
- R2: TCP packets with no flags (NULL), only FIN outside a connection (FIN), or FIN+PSH+URG (Xmas).
- R3 (TRW; Jung, Paxson, Berger and Balakrishnan, 2004): each source's score starts at 1. A new port that turns out closed multiplies it by 4, an open one divides it by 4. 99 or more means scanner; 0.01 or less means normal.
- All numbers come from config.yaml; never hard-code them.

## How to run
- Activate the virtual environment first: source .venv/bin/activate
- Tests: python -m pytest (no root needed).
- Develop the rules against the recordings in recordings/ with replay.py; reading .pcap files needs no root.
- Live capture and firewall changes need root. The human runs those, for example: sudo .venv/bin/python main.py

## How to work with us
- Before writing code, say which files you will change and why.
- After a change, list it file by file: the file, where in the file, and what was added or replaced.
- Never run sudo or nft, and never start a live capture; ask the human to run those commands.
- Don't change models.py, the config.yaml keys or the connection points above without asking first.
- Never read or commit private keys; keys/ is git-ignored.

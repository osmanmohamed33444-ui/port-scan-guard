# port-scan-guard

BGU "Topics in Network Security" (lecturer: Doron Ofek) mini-project by Mohamed Osman and Mohammed Egbaria.
One Python program protects one Linux computer (this Ubuntu VM) against port scans, in three modes:
- Watch: detect scans (rules R1 to R3), label the scan type, unmask decoys, raise alerts.
- Hide: SSH (port 22) looks closed to everyone; it opens for 30 seconds only for an admin who sends a signed one-time knock.
- Fight back: block a confirmed attacker's real address for 10 minutes; never decoys or allowlisted addresses.

The full work plan (goals, success criteria, design, roles, test plan T1-T21, what we measure, demo) is imported here:
@docs/work-plan.md

Where we are now (what is done and what comes next, for each role):
@docs/progress.md

## Scope
- Python 3 only: Scapy, cryptography, FastAPI, SQLite. Don't introduce other languages.
- One protected machine, TCP over IPv4, traffic in both directions (requests and our replies).
- Read packet headers only (addresses, MAC, ports, flags, time); never read or store packet contents.

## Lab
- This machine: Ubuntu VM, 192.168.56.10, lab network card enp0s8. Lab website on 8080, SSH on 22, dashboard on 8000.
- Attacker for tests: Kali VM, 192.168.56.20 (Nmap, Scapy). Admin: the Windows host, 192.168.56.1 (browser, knock client, SSH).
- Send scans and test traffic only to 192.168.56.0/24, never anywhere else.

## Files and owners (A = detection, B = defense and control)
- Both: main.py (connects the parts), config.yaml (all settings), models.py (shared formats), tools/, tests/, recordings/ (saved .pcap files)
- A: capture.py, replay.py, tracker.py, rules.py, unmask.py, alerts.py
- B: firewall.py, guard.nft, modes.py, knock_checker.py, knock_client.py, responder.py, db.py, dashboard/
- A is Mohamed Osman, B is Mohammed Egbaria; git config user.name shows which of us you are working with. Ask before changing a file that belongs to the other role.

## Shared formats: change only after both of us agree
- models.Incident is the one format both roles depend on.
- alerts.publish(incident) runs whenever an incident starts or changes; main.py connects it to db.save_incident(incident), which saves or updates by id, and to responder.on_incident(incident).
- capture.py passes every UDP packet to port 40000 to knock_checker.handle_knock(packet).
- modes.current() returns "watch", "hide" or "fight"; knock_checker.recently_knocked(ip) returns True or False. In Hide mode, rules.py treats a port-22 attempt without a recent knock as a strong scan signal.
- Only firewall.py runs nft commands. Only admin_ips from config.yaml may reach the dashboard.
- main.py calls modes.use_detector(detector.forget_all), so a Reset request from the dashboard can clear the detector's memory. modes.py knows nothing else about Role A, and a reset never touches the firewall, the saved incidents or the mode.

## Detection rules
- R1: 15 or more different ports from one source within 10 seconds (count ports, not packets).
- R2: TCP packets with no flags (NULL), only FIN outside a connection (FIN), or FIN+PSH+URG (Xmas).
- R3 (TRW; Jung, Paxson, Berger and Balakrishnan, 2004): each source's score starts at 1. A new port that turns out closed multiplies it by 4, an open one divides it by 4. 99 or more means scanner; 0.01 or less means normal.
- All numbers come from config.yaml; never hard-code them.
- Scan type, from what happens on an open port: SYN, our SYN-ACK, their RST = "SYN"; SYN, our SYN-ACK, their ACK = "CONNECT"; no flags / only FIN / FIN+PSH+URG = "NULL" / "FIN" / "XMAS". On closed ports SYN and CONNECT look the same: use "UNKNOWN" and say so.
- Unmasking: group packets by source MAC (decoys share the real attacker's MAC), name the real attacker from the ARP table, list the decoys in decoy_ips, and set spoofed when a claimed address belongs to a different MAC; never blame that address. Local network only.
- Alerts: one incident per attacker, merging repeats (no duplicate alerts); say "possible scan"; the explanation names the rule and the evidence, for example "R1: 46 different ports in 8 seconds". Only high-confidence incidents get confirmed=True.
- A card that sends nothing for alerts.forget_seconds is forgotten by the tracker, the rules and alerts, so its next probe starts a new incident that Fight back may block again. The unmasking facts are kept. 0 or less switches this off.

## Hide: signed one-time knock
- Each admin has an Ed25519 key pair. The private key stays on the admin's laptop (admin_keys/ is git-ignored); only public keys are on this machine.
- knock_client.py (runs on Windows) signs: admin name, admin address, time, random nonce, and sends one UDP packet to port 40000. Nothing listens there, so the port looks closed; capture.py reads the packet.
- knock_checker accepts only if all four checks pass: signature by an allowed key, time within the last 30 seconds, nonce never seen before, address in the message equals the packet's source address. Rejected knocks (replayed, modified, expired, unsigned) are reported.
- On success, firewall.py lets that one address reach port 22 for 30 seconds; open SSH sessions continue afterwards.
- While hidden, port 22 must answer exactly like an unused port. Fail closed: if our program stops, the firewall rules stay and SSH stays hidden.

## Fight back: safety rules
- Act only on confirmed incidents, never on a single weak signal.
- Block only the real attacker named by unmasking: never decoy or spoofed addresses, never admin_ips or the allowlist.
- Every block expires by itself after fight_back.block_minutes; the dashboard lists active blocks with an Unblock button.
- A confirmed incident can receive only one successful automatic block. Expiry, manual Unblock, leaving Fight back, or restart do not authorize another automatic block for that same incident. Failed block attempts may be retried; a new confirmed incident is eligible independently.
- Leaving Fight back ends active blocks. Unknown addresses are not eligible for blocking.

## Dashboard and database
- FastAPI plus one HTML/JS page that refreshes every 2 seconds: status, current mode and mode switch, live alerts, incident details, active blocks.
- Reachable only from admin_ips, in every mode.
- SQLite stores incidents, blocks and mode changes, so they survive a restart.
- Never show a fake "monitoring OK": if capture or firewall permissions are missing, show a clear error.

## How to run
- Activate the virtual environment first: source .venv/bin/activate
- Tests: python -m pytest (no root needed).
- Develop the rules against the recordings in recordings/ with replay.py; reading .pcap files needs no root. Replaying the same recording must always give the same incidents.
- Live capture and firewall changes need root. The human runs those, for example: sudo .venv/bin/python main.py

## How to work with us
- Before writing code, say which files you will change and why.
- After a change, list it file by file: the file, where in the file, and what was added or replaced.
- Never run sudo or nft, and never start a live capture; ask the human to run those commands.
- Don't change models.py, the config.yaml keys or the connection points above without asking first.
- Never read or commit private keys; admin_keys/ is git-ignored.
- Don't run git commit or git push: we commit and push ourselves.
- A commit message we may ask you to draft ends with its last line of content and nothing else: no "Co-Authored-By" or other attribution trailer. The grade is personal and Doron may ask either of us about any line, so the history names only the two of us.
- When a step in docs/progress.md is finished, tick its box, add the date and a one-line note, and show us the change.
- The grade is personal and Doron may ask either of us about any line, so explain the reasoning in plain words and keep the code simple enough to defend.

## Role B handoff (2026-12-20)
- B1–B5 complete; 418 automated tests passed with one warning; 18 practical checks passed.
- T15 exposed a false reblock when normal traffic updated an old confirmed incident after expiry. The final policy above replaces timestamp-based reblocking.
- Kali network settings restored. B4 was committed and pushed as 7175fe6.

# Progress

Where the project stands, so either of us (or Claude) can pick up the work.
When a step is finished: tick its box, add the date, and add a one-line note if something is worth knowing.
Roles: A, detection (Mode 1) = Mohamed Osman. B, defense and control (Modes 2 and 3, dashboard) = Mohammed Egbaria.
The full plan is docs/work-plan.md. A runs tests T1 to T9, B runs T10 to T18, and we run T19 to T21 together.

## Setup, together
- [x] Mohamed Osman's lab (2026-11-25): Ubuntu VM 192.168.56.10 (lab network card enp0s8, SSH on 22, lab website on 8080), Kali VM 192.168.56.20 (Nmap 7.99, Scapy 2.7.0), Windows host 192.168.56.1. VirtualBox snapshots: clean-lab, step7-ready.
- [x] Private GitHub repo with the skeleton (2026-11-25): one empty file per part, config.yaml, models.Incident, tests/test_models.py passing.
- [x] Claude Code in the Ubuntu VM, with CLAUDE.md, .claude/settings.json and docs/work-plan.md (2026-11-25).
- [x] Roles chosen (2026-11-25): A = Mohamed Osman, B = Mohammed Egbaria.
- [x] Mohammed Egbaria's own lab on his laptop, and his access to the GitHub repo. (Confirmed by 2026-12-20)
- [x] Both of us agree on the shared formats (models.Incident and the connection points in CLAUDE.md) before coding. (2026-12-20) Settled in practice rather than up front: models.Incident was never changed through the whole integration, and the connection points held.

## A: detection (Mohamed Osman)
Order from the work plan: record each scan type and build replay first; then capture and tracker; then R1, R2 and R3; then scan types, unmasking and incidents. Until B's parts are ready, incidents are printed to the terminal.
A presents: scan detection, TRW (Jung, Paxson, Berger and Balakrishnan, 2004), decoys and spoofing.
- [x] A1. Recordings: one example of each test T1 to T9 in recordings/, captured with tcpdump on Ubuntu (headers only; one of us runs it with sudo) while Kali scans. Disconnect the NAT adapters for T7. recordings/README.md says what each file contains and the expected result. (2026-11-26) 11 files (TCP and ARP, headers only, -s 96); every file also holds the operator's own SSH session, which must never alert.
- [x] A2. replay.py and capture.py: read packets from a recording, or live from enp0s8, and turn each one into the same small record (time, MACs, IPs, ports, TCP flags, direction). Every UDP packet to port 40000 goes to knock_checker.handle_knock(packet). (2026-11-27) Live T3 check: 2024 packets and 0 dropped with a 32 MB receive buffer (Scapy's default buffer dropped 82%); Scapy decodes about 400-500 packets a second here, so a burst is processed a few seconds late, which doesn't change results because the rules use packet time.
- [x] A3. tracker.py: for each sender, the ports it tried, when, and how each attempt ended (our SYN-ACK = open, our RST = closed, then the sender's RST or ACK). (2026-11-28) Senders are (claimed address, MAC) pairs; only our first answer per port counts and only our RST means closed; checked on all 11 recordings.
- [x] A4. rules.py: R1, R2 and R3 with every number from config.yaml, plus the Hide-mode signal (port 22 without a recent knock, using modes.current() and knock_checker.recently_knocked(ip), with stand-ins until B's code exists). A unit test for each rule. (2026-11-28) Note: nothing resets during a run (each port's first answer, R3 decisions), so each live A8 test and each part of the demo starts with a fresh program run; forgetting idle senders would need a new config.yaml key, for both of us to decide.
- [x] A5. Scan-type labels: SYN, CONNECT, NULL, FIN, XMAS, or UNKNOWN when only closed ports were hit. (2026-11-28) rules.scan_type() works the label out again from the tracker on every call; in T4 and T9 it is still UNKNOWN when R1 and R3 fire (final at attempts 28 and 18), so A7 must publish again when it changes. Each SYN-ACKed connection is half-open, full-connection or normal (data), and normal ones are no scan evidence.
- [x] A6. unmask.py: group packets by MAC, name the real attacker from the ARP table, fill decoy_ips, set spoofed. (2026-11-28) Facts come from ARP and from every packet we send; an address is named only when the facts pair it one-to-one with its card, otherwise nobody (A7 writes "unknown", never confirmed). T7: 192.168.56.20 behind 10 decoys; T8: 192.168.56.20 from Kali's one ARP request, 192.168.56.1 spoofed. The fields are final when the first rule fires, but the text can still gain a source (T5, T8), so A7 must publish again.
- [x] A7. alerts.py: one Incident per attacker, repeats merged, severity, confirmed only when confident, an explanation with evidence; publish(incident) every time an incident starts or changes. (2026-11-28) One incident per card for the whole run: T7's 11 addresses and T9's four runs are one incident each, T1 and T2 give none. confirmed = strong evidence (R3, or R1 with R2 or HIDE) and a named attacker. Changes to rules, scan type, unmasking, severity or confirmed are published at once, growing counts at most every alerts.update_seconds and at the end of the run. main.py runs it live and with --replay.
- [x] A8. Tests T1 to T9, first on the recordings with replay, then live. Measure: detected or missed per rule, false alarms, detection time (seconds and probes), simple counter vs TRW on the slow scan, unmasking accuracy, effect of changing the R1 limits. (2026-11-30) All numbers are in docs/results.md.
  - Replay half (2026-11-28): python -m tools.measure runs the real chain on every recording and writes docs/results.md. All 11 recordings give their expected result with no false alarm, and in every scan R3 fires before R1 (after 4 to 8 ports). Live, main.py now prints under each incident how many seconds after its triggering packet it was shown.
  - Live half (2026-11-30): all 11 tests run again with main.py live, recorded into recordings/live/ with main.py's output next to each recording (.txt). No packet lost, the same results as the recordings, and every first alert shown 0.006 to 0.18 s after its packet. During big floods (T7, T9) the one CPU falls up to about 11 s behind and then catches up.

## B: defense and control (Mohammed Egbaria)
Order from the work plan: firewall rules, then Hide (knock client and checker); database and dashboard on fake incidents; the mode switch, then Fight back. Mohammed Egbaria keeps this list up to date.
- [x] B1. firewall.py and guard.nft (only firewall.py runs nft; the dashboard is reachable only from admin_ips). (2026-12-13) One table, inet guard, rebuilt at every start; sets blocked and knocked (each address with its own expiry) and hidden_ports (Hide); 12 unit tests with nft faked, and 9 live checks on the VMs passed. Agreed: restarting the program clears blocks and SSH permissions, and the rules are not loaded at boot.
- [x] B2. Hide: knock_client.py and knock_checker.py (Ed25519 keys, the four checks, port 22 open to one address for 30 seconds). (2026-12-17) Signed knock implementation and VM validation completed.
- [x] B3. db.py and dashboard/, built on fake incidents from tools/fake_incidents.py. (2026-12-18) 336 automated tests and 12 VM checks passed; committed as dc6d8fb.
- [x] B4. modes.py (the mode switch), then responder.py (Fight back: 10-minute blocks, allowlist, Unblock button). (2026-12-20) Final policy validated; committed and pushed as 7175fe6.
- [x] B5. Tests T10 to T18. (2026-12-20) Role B final validation: 418 automated tests and 18 practical checks passed; one warning.

## Together, at the end
- [x] Connect the parts in main.py (alerts.publish to db.save_incident and responder.on_incident), and switch B from fake incidents to real ones. (2026-12-20) Integration reviewed.
- [x] Tests T19 to T21, and the results table. (2026-12-20) All three passed; documented in docs/results.md. Final automated suite: 418 passed, 1 warning.
- [ ] Documentation (each of us for his own parts), the presentation, a Zoom rehearsal and a backup video.

## Still open
- Doron's approval of the updated plan, the final submission date and the presentation format.
- config.yaml defaults: decided on 2026-12-20 to keep knock port 40000, SSH open for 30 seconds and blocks of 10 minutes as they are. Mohammed to confirm (see the merge note below).
- Known limitation: Ctrl+C may interrupt incident processing. Graceful shutdown was deferred because it is not an explicit work-plan requirement.
- For Mohammed (from A6, 2026-11-28). Please confirm, or tell me if you'd prefer it differently:
  - config.yaml has a new setting, local_network: 192.168.56.0/24 (our lab network). No existing setting changed.
  - When the detector can't safely tell the attacker's real address, Incident.attacker_ip is the text "unknown" and confirmed is False. Your responder only acts on confirmed incidents, so it never tries to block it, and the dashboard can show "unknown" as it is.
- For Mohammed (from A7, 2026-11-28). Please confirm, or tell me if you'd prefer it differently:
  - publish(incident) sends a new Incident whenever an incident starts or changes, always with the same id, so db.save_incident updates by id. Changes to rules, scan_type, attacker_ip, decoy_ips, spoofed, severity or confirmed come at once; growing counts (last_seen, ports_tried, sample_ports, the explanation) at most once every alerts.update_seconds, and at the end of the run. confirmed can go back to False if the attacker becomes contested (attacker_ip is then "unknown"); a block already made simply expires. Our incidents always have action None, so please keep the action you set when you update by id.
  - Incident ids are now uuid5 of the card and the start time (still 32 hex characters), so a replay gives the same ids and the dashboard shows no copies. The comment in models.py says so; nothing else there changed.
  - Incident.rules can include "HIDE" (port 22 tried without a recent knock, in Hide or Fight back mode), next to "R1", "R2" and "R3".
  - main.py now runs Role A's chain: live with sudo .venv/bin/python main.py, and on a recording with python main.py --replay recordings/<file>.pcap [--mode watch|hide|fight]. Incidents are printed until your parts exist. At the connect step, your db.save_incident and responder.on_incident plug in where live() in main.py passes alerts.publish; a replay never reaches the responder.
  - config.yaml has a new setting, alerts.update_seconds: 10 (how often, at most, an incident's growing counts are published). No existing setting changed.
- For Mohammed (from A8, 2026-11-28), for your information; nothing changes on your side:
  - Live, main.py now prints one more line under each incident: how many seconds after the packet that triggered it the incident was shown. live() still calls alerts.publish for every incident, so your db.save_incident and responder.on_incident still plug in at alerts.publish.
  - tools/measure.py (new) writes docs/results.md from the recordings. It never calls alerts.publish, so it can't reach your parts. Its "Confirmed" column (section 2) is the earliest probe at which Fight back may block, which may help with your T15 and T16.
- For Mohammed (from the merge, 2026-12-20). I pulled your six commits, ran the suite (418 passed, 1 warning, the same as yours) and read through the integration. Nothing below needs a decision from you, but please say if you disagree with any of it:
  - Comments I changed in your files: comments and imports only, no behaviour. (1) responder.py's docstring still described the old policy ("blocked again at the incident's next update"), so I rewrote those bullets to match may_block_again. (2) knock_checker.py had no module docstring, so I added one: the knock format, the four checks, and the two callers. (3) main.py's docstring still said your parts didn't exist yet, and it imported threading, db, firewall, modes and responder twice. The suite still passes. Say the word and I'll revert any of it.
  - data/ ownership. On my machine sudo main.py ran first, so db.py's mkdir created data/ and incidents.db owned by root; the dashboard, which starts without sudo, could then show the page but not write a mode switch or an Unblock. I think yours worked because tools/fake_incidents.py created data/ as your user during B3, before root ever touched it. I decided not to ask you to change db.py: instead README now documents the one-time "sudo chown -R $USER:$USER data". Tell me if you would rather fix it in db.py.
  - Blocking the same attacker twice. may_block_again allows one successful block per incident, and my alerts.py keeps one incident per attacker card for the whole run, so once a block expires that attacker is not blocked again until main.py restarts. I am accepting your T15 reasoning and have written the wider consequence into docs/results.md, rather than changing alerts.py, which would need a new config.yaml key and would invalidate the A8 numbers.
  - config.yaml defaults: keeping knock port 40000, SSH open for 30 seconds and blocks of 10 minutes. Please confirm.
  - README now has a "Running the system" section with both start commands, since the dashboard's was only in dashboard/app.py's docstring.
  - Still waiting on you: the questions in the A6 and A7 notes above.

## Role B final handoff (2026-12-20)
- A confirmed incident can receive only one successful automatic block. Expiry, manual Unblock, leaving Fight back, or restart do not authorize another automatic block for that same incident. Failed block attempts may be retried; a new confirmed incident is eligible independently.
- Kali network settings restored. Role B Git review, commit and push completed (7175fe6). Final submission preparation remains open.
- Joint sign-off is not implied by Role B completion.

## Joint integration status (2026-12-20)
- Integration reviewed and T19-T21 passed.
- Final automated suite: 418 passed, 1 warning in 8.37s.
- No additional code changes identified as necessary.
- Presentation, rehearsal, submission preparation and joint sign-off remain open.

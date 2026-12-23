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
- [x] A4. rules.py: R1, R2 and R3 with every number from config.yaml, plus the Hide-mode signal (port 22 without a recent knock, using modes.current() and knock_checker.recently_knocked(ip), with stand-ins until B's code exists). A unit test for each rule. (2026-11-28) Note: nothing resets during a run (each port's first answer, R3 decisions), so each live A8 test and each part of the demo starts with a fresh program run; forgetting idle senders would need a new config.yaml key, for both of us to decide. (Done 2026-12-21: alerts.forget_seconds, see "Idle senders are forgotten" below.)
- [x] A5. Scan-type labels: SYN, CONNECT, NULL, FIN, XMAS, or UNKNOWN when only closed ports were hit. (2026-11-28) rules.scan_type() works the label out again from the tracker on every call; in T4 and T9 it is still UNKNOWN when R1 and R3 fire (final at attempts 28 and 18), so A7 must publish again when it changes. Each SYN-ACKed connection is half-open, full-connection or normal (data), and normal ones are no scan evidence.
- [x] A6. unmask.py: group packets by MAC, name the real attacker from the ARP table, fill decoy_ips, set spoofed. (2026-11-28) Facts come from ARP and from every packet we send; an address is named only when the facts pair it one-to-one with its card, otherwise nobody (A7 writes "unknown", never confirmed). T7: 192.168.56.20 behind 10 decoys; T8: 192.168.56.20 from Kali's one ARP request, 192.168.56.1 spoofed. The fields are final when the first rule fires, but the text can still gain a source (T5, T8), so A7 must publish again.
- [x] A7. alerts.py: one Incident per attacker, repeats merged, severity, confirmed only when confident, an explanation with evidence; publish(incident) every time an incident starts or changes. (2026-11-28) One incident per card while it keeps probing: T7's 11 addresses and T9's four runs are one incident each, T1 and T2 give none. (From 2026-12-21 a card silent for alerts.forget_seconds starts a new incident; T9's 27-second gaps are far below it, so nothing changed.) confirmed = strong evidence (R3, or R1 with R2 or HIDE) and a named attacker. Changes to rules, scan type, unmasking, severity or confirmed are published at once, growing counts at most every alerts.update_seconds and at the end of the run. main.py runs it live and with --replay.
- [x] A8. Tests T1 to T9, first on the recordings with replay, then live. Measure: detected or missed per rule, false alarms, detection time (seconds and probes), simple counter vs TRW on the slow scan, unmasking accuracy, effect of changing the R1 limits. (2026-11-30) All numbers are in docs/results.md.
  - Replay half (2026-11-28): python -m tools.measure runs the real chain on every recording and writes docs/results.md. All 11 recordings give their expected result with no false alarm, and in every scan R3 fires before R1 (after 4 to 8 ports). Live, main.py now prints under each incident how many seconds after its triggering packet it was shown.
  - Live half (2026-11-30): all 11 tests run again with main.py live, recorded into recordings/live/ with main.py's output next to each recording (.txt). No packet lost, the same results as the recordings, and every first alert shown 0.006 to 0.18 s after its packet. During big floods (T7, T9) the one CPU falls up to about 11 s behind and then catches up.

## B: defense and control (Mohammed Egbaria)
Order from the work plan: firewall rules, then Hide (knock client and checker); database and dashboard on fake incidents; the mode switch, then Fight back. Mohammed Egbaria keeps this list up to date.
- [x] B1. firewall.py and guard.nft (only firewall.py runs nft; the dashboard is reachable only from admin_ips). (2026-12-13) One table, inet guard, rebuilt at every start; sets blocked and knocked (each address with its own expiry) and hidden_ports (Hide); 12 unit tests with nft faked, and 9 live checks on the VMs passed. Agreed: restarting the program clears SSH permissions, and the rules are not loaded at boot. (Corrected 2026-12-21: B4 changed the other half. responder.restore puts each saved block back for the time it has left when the restored mode is Fight back, and ends them in any other mode.)
- [x] B2. Hide: knock_client.py and knock_checker.py (Ed25519 keys, the four checks, port 22 open to one address for 30 seconds). (2026-12-17) Signed knock implementation and VM validation completed.
- [x] B3. db.py and dashboard/, built on fake incidents from tools/fake_incidents.py. (2026-12-18) 336 automated tests and 12 VM checks passed; committed as dc6d8fb.
- [x] B4. modes.py (the mode switch), then responder.py (Fight back: 10-minute blocks, allowlist, Unblock button). (2026-12-20) Final policy validated; committed and pushed as 7175fe6.
- [x] B5. Tests T10 to T18. (2026-12-20) Role B final validation: 418 automated tests and 18 practical checks passed; one warning.

## Together, at the end
- [x] Connect the parts in main.py (alerts.publish to db.save_incident and responder.on_incident), and switch B from fake incidents to real ones. (2026-12-20) Integration reviewed.
- [x] Tests T19 to T21, and the results table. (2026-12-20) All three passed; documented in docs/results.md. Final automated suite: 418 passed, 1 warning.
- [x] Documentation (each of us for his own parts). (2026-12-21) docs/report.md: how a packet becomes an incident and a response, what each file does, the decisions, and the limits, with who built what per part; README lists every document. (Updated 2026-12-23) Every section checked against the code (forget_seconds 30, the Reset button, 443 tests), with a section describing every file, a reference list, and five stale docstrings corrected; docs/report.pdf is the version to hand in, built from report.md, with the path of one packet drawn as Figure 1.
- [x] The presentation and the demo runbook. (2026-12-21) docs/presentation.md: 14 slides with who presents what, the four demo rounds with the real commands, the pre-demo checklist, what to do when something fails live, the backup-video shot list and the likely questions. The slide count and timings are provisional until Doron confirms the format. The deck itself is docs/presentation.pptx (14 slides, speaker notes in the notes pane); it was built on this VM, which has no PowerPoint or LibreOffice, so Mohamed Osman checked it by eye and accepted it on 2026-12-21. Restructured on 2026-12-22: three slides now show how the system is built (how it runs, Role A in five files, Role B in four files), the incident slide was dropped because round 1 shows a real incident, and the limits of detection joined the costs slide, so still 14 slides; slides and demo now interleave, one demo round after each mode's slides, about 36 minutes before questions.
- [ ] The Zoom rehearsal and the backup video. Both need the two VMs and both of us; the checklist and the shot list are in docs/presentation.md.

## Still open
- Doron's approval of the updated plan, the final submission date and the presentation format.
- Known limitation: Ctrl+C may interrupt incident processing. Graceful shutdown was deferred because it is not an explicit work-plan requirement.
- Known limitation (found live on 2026-12-21): the nft table inet guard outlives the main.py that loaded it. If main.py stops while the mode is Hide or Fight back, the firewall keeps answering port 22 with a TCP reset, but knock_checker is no longer running to add an admin's address to the knocked set: a valid signed knock still reaches UDP port 40000, and nothing reads it. Unless an SSH session was already open (open sessions keep working), the machine can't be reached over SSH at all, and recovery needs the VM's own console (sudo nft delete table inet guard). firewall.py rebuilds the table at the next main.py start, so nothing is lost. A longer-lived deployment would drop the table on a clean exit (which gives up the fail-closed rule in CLAUDE.md), or keep the detector and the firewall rules under one service.

## Decided (2026-12-21)
Mohammed Egbaria handed off Role B on 2026-12-20 (see "Role B final handoff" below), and Mohamed Osman carries Role B's side from here, so the questions this file used to ask Mohammed are settled. Each item below is agreed and in force.
- config.yaml defaults, confirmed on 2026-12-21 and unchanged: knock port 40000, SSH open for 30 seconds, blocks of 10 minutes.
- From A6 (2026-11-28), settled on 2026-12-21:
  - config.yaml has the setting local_network: 192.168.56.0/24 (our lab network). No existing setting changed.
  - When the detector can't safely tell the attacker's real address, Incident.attacker_ip is the text "unknown" and confirmed is False. responder.py acts only on confirmed incidents, so it never tries to block it, and the dashboard shows "unknown" as it is (marked "not named").
- From A7 (2026-11-28), settled on 2026-12-21:
  - publish(incident) sends a new Incident whenever an incident starts or changes, always with the same id, so db.save_incident updates by id. Changes to rules, scan_type, attacker_ip, decoy_ips, spoofed, severity or confirmed come at once; growing counts (last_seen, ports_tried, sample_ports, the explanation) at most once every alerts.update_seconds, and at the end of the run. confirmed can go back to False if the attacker becomes contested (attacker_ip is then "unknown"); a block already made simply expires. Role A's incidents always have action None, and db.save_incident keeps the action responder.py set when it updates by id.
  - Incident ids are uuid5 of the card and the start time (32 hex characters), so a replay gives the same ids and the dashboard shows no copies. The comment in models.py says so; nothing else there changed.
  - Incident.rules can include "HIDE" (port 22 tried without a recent knock, in Hide or Fight back mode), next to "R1", "R2" and "R3".
  - main.py runs the chain live with sudo .venv/bin/python main.py, and on a recording with python main.py --replay recordings/<file>.pcap [--mode watch|hide|fight]. Live, every incident goes to alerts.publish, which prints it, and then main.defend saves it with db.save_incident and hands it to responder.on_incident; a replay only prints, so it never reaches the database or the responder.
  - config.yaml has the setting alerts.update_seconds: 10 (how often, at most, an incident's growing counts are published). No existing setting changed.
- From A8 (2026-11-28), for information:
  - Live, main.py prints one more line under each incident: how many seconds after the packet that triggered it the incident was shown. live() still calls alerts.publish for every incident, and main.defend then hands it to db.save_incident and responder.on_incident.
  - tools/measure.py writes docs/results.md from the recordings. It never calls alerts.publish, so it can't reach the database or the firewall. Its "Confirmed" column (section 2) is the earliest probe at which Fight back may block, which matters for T15 and T16.
- From the merge (2026-12-20), settled on 2026-12-21. Mohammed's six commits were pulled, the suite run (418 passed, 1 warning, the same as his) and the integration read through:
  - Comments and imports only, no behaviour (commit 7e1b527): (1) responder.py's docstring had still described the old policy ("blocked again at the incident's next update"); its bullets now match may_block_again. (2) knock_checker.py has a module docstring: the knock format, the four checks, and the two callers. (3) main.py's docstring no longer says Role B's parts don't exist yet, and main.py no longer imports threading, db, firewall, modes and responder twice. The suite still passes.
  - data/ ownership: db.py creates data/ and incidents.db the first time the database is opened, owned by whichever program got there first. If sudo main.py runs first they belong to root, and the dashboard, which starts without sudo, can show the page but not write a mode switch or an Unblock. db.py stays as it is; README documents the one-time fix, "sudo chown -R $USER:$USER data". (On Mohammed's machine it probably worked because tools/fake_incidents.py created data/ as his user during B3, before root ever touched it.)
  - Blocking the same attacker twice: may_block_again allows one successful block per incident, and alerts.py keeps one incident per attacker card for the whole run, so once a block expires that attacker is not blocked again until main.py restarts. Role B's T15 reasoning is accepted, and the wider consequence is in docs/results.md ("One automatic block per incident"). alerts.py stays as it is: changing it would need a new config.yaml key and would invalidate the A8 numbers. (Superseded 2026-12-21: the key was added and the A8 numbers were re-measured unchanged, see "Idle senders are forgotten" below. may_block_again and Role B's T15 reasoning are untouched.)
  - config.yaml defaults: confirmed unchanged (the first item of this section).
  - README has a "Running the system" section with both start commands; before, the dashboard's was only in dashboard/app.py's docstring.

## Idle senders are forgotten (2026-12-21)

Found during our own rehearsal: once Fight back had blocked an attacker, that attacker could never be
blocked again, however long it waited and whatever it did next, until main.py was restarted. The
block is one per incident, and an incident used to last the whole run. A detector you have to restart
by hand to stay protected is not much of a detector.

What changed, file by file:
- config.yaml: new key `alerts.forget_seconds` (300 at first, 30 from 2026-12-23). 0 or less switches
  it off, which restores exactly the behaviour the A8 numbers were measured with.
- tracker.py: `Tracker.forget(mac)` drops that card's senders and the connections they opened.
- rules.py: `forget_card(senders, mac)` plus `Rules.forget(mac)`, which clears R1, R2, R3, HIDE and
  the attempt counts for every sender behind the card.
- alerts.py: `Alerts.forget(mac)` publishes whatever is still held back, then drops the incident, so
  the card's next probe starts a new one with a new id. `Detector` remembers each card's last probe
  by packet time and calls the three forgets before handling a record that arrives after the gap.
  Only the card's own probes count as activity: our replies and ARP do not.
- tests/test_forget.py: 13 tests for the boundary, what counts as activity, the 0 switch, and that
  the tracker and the rules really drop the card.

Deliberately kept: the A6 facts (which card owns which address). They describe the network, not the
attack, so a returning scanner is named at once instead of waiting for ARP again.

Why the number is measured, not guessed. The longest silence by the attacker's card in any of the 11
recordings is 15.6 s (t6_slow); the longest by any card is 37.2 s.

Verified: 431 tests pass (418 before, 13 new). `python -m tools.measure` reproduces the generated part
of docs/results.md byte for byte, so no published number moved. T9 replays to one incident with the
same id as before, c7cae9a1.

Still true, and deliberate: an attacker who keeps scanning without a pause gets one automatic block
per incident. Role B's T15 reasoning and may_block_again are untouched.

## The gap set to 30 seconds, and a Reset button (2026-12-23)

Two changes so the demo does not need main.py restarted between parts.

**alerts.forget_seconds: 300 -> 30.** Measured first, by replaying every recording at 10, 15, 20, 25,
30, 45, 60 and 300 seconds. From 20 upwards every recording gives exactly the result it gives today.
At 15 and below t6_slow produces no incident at all: its probes are 15 s apart, so the card is
forgotten between every one and TRW's score never climbs. The cliff is 15.6 s, the longest silence by
the attacker's card in any recording, so 30 is about twice the margin. Re-running
`python -m tools.measure` reproduces the generated part of docs/results.md byte for byte.
The cost, stated: nmap -T0 paces probes about five minutes apart and is out of reach at 30, as it
nearly was at 300. For anything outside the lab this number should be far higher.

**A Reset button on the dashboard.** It clears what the detector holds in memory - the tracker, the
rules and the open incidents - so every machine is judged afresh from its next packet. It does not
touch the saved incidents, the active blocks, the mode or the firewall, so protection never drops
while it happens. In Fight back a reset makes the attacker eligible for a new block, so an old block
still has to be ended with Unblock first.

- db.py: "reset" added to REQUEST_KINDS, so it travels the same path as a mode switch and an Unblock.
- dashboard/app.py: POST /api/reset, admin-only like the others. It takes no body.
- dashboard/index.html: a Reset button under the mode switch, with a confirmation naming what is and
  is not cleared.
- modes.py: use_detector(forget_all) and reset_detector(). A callback, because modes.py is Role B and
  knows nothing else about Role A; without it a reset fails with a clear reason.
- alerts.py: Detector.forget_all(), the same three forgets as the idle gap, returning how many cards
  were forgotten.
- main.py: connects the two after the detector is built.
- tests/test_reset.py (10) and two more in tests/test_dashboard.py.

**And the dashboard's latest high-severity detection panel,** beside the health list: the newest
incident with strong evidence, large, with its rules, scan type, port count and any decoys, spoofing
or action. It reads the state the page already fetches; no new server work.

Verified: 443 tests pass (431 before, 12 new).

## Role B final handoff (2026-12-20)
- A confirmed incident can receive only one successful automatic block. Expiry, manual Unblock, leaving Fight back, or restart do not authorize another automatic block for that same incident. Failed block attempts may be retried; a new confirmed incident is eligible independently.
- Kali network settings restored. Role B Git review, commit and push completed (7175fe6). Final submission preparation remains open.
- Joint sign-off is not implied by Role B completion.

## Joint integration status (2026-12-20)
- Integration reviewed and T19-T21 passed.
- Final automated suite: 418 passed, 1 warning in 8.37s.
- No additional code changes identified as necessary.
- Presentation, rehearsal, submission preparation and joint sign-off remain open.

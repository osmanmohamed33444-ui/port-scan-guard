# Work plan: Port Scan Detection and Defense System

From our work plan for the lecturer, Doron Ofek (submitted 19 November 2026, updated 22 November 2026), and our project briefing (24 November 2026).
Course: Topics in Network Security, Ben-Gurion University. Team: Mohamed Osman and Mohammed Egbaria.
Option 2 from the course ideas list (Port Scan Detector), extended with three defense modes after the lecturer's feedback.
Project type: a defensive tool, built and tested only on our own machines.

## In one sentence
A program that protects a computer against network reconnaissance: it detects port scans (fast, stealthy and very slow), names the real attacker even when they hide behind fake addresses, can make the administrator's remote-access service invisible to anyone without a key, and can automatically block a confirmed attacker, explaining everything on a simple web page.

## Goals
1. Watch the protected computer's traffic and pull out the useful header fields of each packet, including the network card (MAC) that sent it.
2. Detect fast scans (many ports in a short time).
3. Detect stealth scans that use unusual packet types (NULL, FIN and Xmas).
4. Detect slow scans with TRW, a method that does not depend on time at all.
5. Tell the scan type (SYN scan, full-connection scan, or stealth scan).
6. Name the real attacker behind decoy and spoofed addresses.
7. Hide SSH from everyone except administrators who send a valid signed knock (Mode 2).
8. Automatically and temporarily block a confirmed attacker, safely (Mode 3).
9. Produce a clear alert for every incident, save incidents in a database, and show them on a web dashboard that also switches between the modes.
10. Measure detection and defense quality with planned experiments and report the results honestly, including misses and false alarms.

## Success criteria
| Area | Success means |
|---|---|
| Packet capture | The program sees our test traffic and reads the sender (address and network card), receiver, port, packet type and time of each packet. |
| Fast scans | Every fast Nmap scan in our tests produces an alert with the correct attacker address. |
| Stealth scans | NULL, FIN and Xmas scans are each detected and labeled correctly. |
| Slow scans | A slow Nmap scan (one probe every 15 seconds) is detected by the TRW rule, while the simple counter misses it. |
| Scan type | SYN scans and full-connection scans are labeled correctly when open ports are involved. |
| Unmasking | In decoy scans, the alert names the real attacker, and no decoy address is reported as the attacker. |
| Spoofed sources | Packets that claim another machine's address are flagged as spoofed, and that machine is not blamed. |
| Hide | With Hide on, a scan does not reveal SSH (port 22 answers like an unused port), while the website stays reachable. |
| Knocking | An administrator with a valid key can connect after knocking. Replayed, modified, expired and unsigned knocks are all rejected. |
| Fight back | A confirmed attacker is blocked automatically for a limited time. Decoy and allowlisted addresses are never blocked. |
| False alarms | Normal activity (web browsing, SSH login, repeated requests) produces no scan alert, or every false alarm is documented and explained. |
| Explanations | Every alert says which rule fired and shows the evidence (for example "46 ports in 8 seconds"). |
| Saved history | Alerts remain available after the program is restarted. |
| Repeatable tests | Saved recordings of traffic can be replayed and always give the same results. |

## Scope (deliberately focused, so every part is finished and tested)
- One protected Linux computer (a virtual machine).
- TCP traffic over IPv4, watched in both directions (requests and replies).
- Three detection rules: fast scan, stealth scan, slow scan (TRW); labeling the scan type.
- Unmasking the real attacker behind decoy and spoofed addresses.
- Three operating modes, switched from the dashboard: Watch, Hide and Fight back.
- Signed single-packet knocking for administrator access (Mode 2).
- Automatic, temporary blocking with an allowlist and automatic expiry (Mode 3).
- Alerts with evidence and no duplicate alerts; a SQLite database and a simple web dashboard.
- Replay of saved traffic recordings for repeatable tests; evaluation experiments with a results table.
- Only packet headers are read (sender, port, packet type), never the content of the traffic.

## How the system works
Network packets -> Capture (read headers) -> Tracker (follow each port) -> Detect (R1-R3 and unmasking) -> Alerts (group and explain) -> Response (firewall actions) -> Database (SQLite) -> Dashboard (web page)

| Part | What it does | Built with |
|---|---|---|
| Capture | Listens on the network card and copies only the header fields we need from each packet, including which network card sent it. Also picks up knock packets for Mode 2. | Python + Scapy |
| Tracker | Follows what happened with every contacted port: did we answer "open" or "closed", and how did the other side react? | Python (our code) |
| Rules | Three detection rules look at the tracker's information and decide if a scan is happening. | Python (our code) |
| Unmasking | Groups packets by the network card that sent them, exposes decoy and spoofed addresses, and names the real attacker. | Python (our code) |
| Alerts | Turns rule decisions into one clear incident per attacker, adds the evidence, and avoids repeating the same alert. | Python (our code) |
| Knock checker | Mode 2: verifies signed knocks and lets the sender reach SSH for 30 seconds. | Python + cryptography library |
| Responder | Mode 3: blocks a confirmed attacker for a limited time. | Python (our code) |
| Firewall rules | Linux's built-in firewall, configured with our short rules file. We use it; we do not change the operating system. | nftables (configuration) |
| Knock client | A small program an administrator runs on their own computer before connecting with SSH. | Python |
| Database | Stores incidents, blocks and mode changes so they survive a restart. | SQLite |
| Dashboard | A small web server plus one web page that shows status, the current mode with a mode switch, live alerts, incident details and active blocks. Refreshes every 2 seconds. | FastAPI + HTML/JS |
| Replay tool | Feeds a saved traffic recording (PCAP file) into the system instead of live traffic, for repeatable tests. | Python + Scapy |

Why we watch both directions: when a scanner knocks on a port, our computer answers either "open" (SYN-ACK) or "closed" (RST). These answers tell us whether each probe succeeded or failed. That is what separates the scan types, and it is the input of the slow-scan rule (R3).

## The three operating modes
The mode is chosen from the dashboard. Each mode includes everything in the mode before it. Detection always runs, because it only observes. Anything that changes traffic is turned on deliberately, because a mistake there could affect real users.

| Mode | What it adds | What an attacker experiences | Effect on normal users |
|---|---|---|---|
| 1. Watch | Detection rules, scan type, unmasking and alerts | The scan works, but it is detected and the real attacker is named | None |
| 2. Hide | SSH is reachable only after a signed knock | The scan finds only the public website | Administrators run one extra command before SSH |
| 3. Fight back | Automatic, temporary blocking of the confirmed attacker | Cut off after a few probes; follow-up attempts fail | A false alarm could block a user for up to 10 minutes; the allowlist and automatic expiry limit this |

Each mode is a complete, working stage on its own. The same attack can be run under each mode to show, and measure, what each layer of defense adds.

## Mode 1, Watch: detecting scans
- R1, fast scan (counting): for each sender, count how many different ports it contacted in the last few seconds. Starting value: 15 or more different ports within 10 seconds. To be fine-tuned by our tests. Count different ports, not packets, because a browser sends many packets but only to one or two ports.
- R2, stealth scan (strange packets): NULL scan = no flags at all; FIN scan = only the FIN flag, outside any connection; Xmas scan = FIN, PSH and URG together. Normal traffic never looks like this, so even one such packet is a strong sign of scanning.
- R3, slow scan (Threshold Random Walk, TRW): from "Fast Portscan Detection Using Sequential Hypothesis Testing" (Jung, Paxson, Berger and Balakrishnan, 2004). Normal users connect to services that exist, so their attempts almost always succeed; scanners try ports blindly, so their attempts mostly fail. Every sender's suspicion score starts at 1; a new port that turns out closed multiplies it by 4; an open port divides it by 4. At 99 the sender is a scanner; at 0.01 it is normal and we stop worrying about it. About 4 failed attempts catch a scanner, however slowly they arrive. The paper caught scanners of many computers; we adapt it to a scanner of many ports on one computer.

Labeling the scan type:

| What we see on an open port | Scan type |
|---|---|
| Scanner sends SYN, we answer SYN-ACK, scanner cancels with RST | SYN scan ("half-open", Nmap's default) |
| Scanner sends SYN, we answer SYN-ACK, scanner completes the connection with ACK | Full-connection scan (nmap -sT) |
| Packets with no flags, only FIN, or FIN+PSH+URG | NULL / FIN / Xmas stealth scan |

On closed ports, SYN and full-connection scans look the same, because the connection is refused before it can be completed. Then the alert honestly says the exact type could not be decided.

Unmasking the real attacker:
- A packet's sender address is a field the sender fills in, and nothing checks it. Nmap uses this in two ways.
- Decoy scan: every probe is sent several times, once from the attacker's real address and once from each of several invented addresses (nmap -D RND:10 adds 10 decoys).
- Spoofed scan: probes carry the address of an innocent machine (as in Nmap's idle scan), so a detector would blame that machine.
- On a local network, every packet also carries the hardware ID (MAC address) of the network card that physically sent it. Nmap changes the sender address but not the card, so all decoy packets share one MAC. The detector groups packets by MAC and names the real attacker using the computer's own table of which address belongs to which card (the ARP table). The same check flags packets whose claimed address belongs to a different card, so an innocent machine is not blamed.
- Instead of 11 alerts we show one: "real attacker 192.168.56.20, hiding behind 10 decoys".
- Limits: this works on the local network only, because routers replace the MAC at every hop. An attacker who also fakes the MAC can hide which address is real, but the decoys are still detected as one machine.

Every alert contains: the attacker address (the real one when decoys are detected) and any decoy addresses, the target address, first and last time seen, which rule(s) fired, the scan type, the number of ports tried, example ports, a severity level, any action taken (for example a block), and a one-line explanation (for example "R1: 46 different ports in 8 seconds"). Repeated detections from the same attacker are merged into one incident instead of many alerts. Alerts say "possible scan", because a scan can also be done for legitimate reasons.

## Mode 2, Hide: invisible administrator access
SSH is the service administrators use to control the computer remotely. Whoever gets in through it usually controls the whole machine, which makes it a favorite target, both for password guessing and for attacks on bugs in the SSH software. Only administrators need it, so in Hide mode it is invisible to everyone else. Public services, such as the website, stay visible. This applies the "default deny" principle of Zero Trust: every sender is treated as a stranger until it proves who it is.

Keys: each administrator has an Ed25519 key pair. The private key never leaves the administrator's computer. The public key, stored on the protected computer, can only check signatures, not create them, so it is harmless if leaked. Removing an administrator's public key removes their access.

How a connection works:
1. By default, SSH (port 22) is closed to everyone and answers exactly like an unused port, so it does not stand out in a scan.
2. The administrator runs the knock client. It signs a short message (who they are, their address, the time and a random number) with their private key and sends it as a single packet. Nothing listens for this packet, so its port also looks closed; our capture part reads it.
3. The knock checker verifies four things: the signature matches an allowed public key; the time is within the last 30 seconds; the random number has not been used before; the address inside the message matches the address the packet came from.
4. If all checks pass, the firewall lets that one address reach SSH for 30 seconds. The administrator then logs in to SSH as usual, so the normal SSH login is still required.
5. After 30 seconds the permission expires on its own. Sessions that are already open continue; a new connection needs a new knock.

What an attacker sees in Hide mode:
- A scan shows only the public website. Port 22 looks like any unused port.
- A recorded knock sent again is rejected, because its random number was already used.
- A knock with a changed address fails the signature check, and a new knock cannot be made without a private key.
- Any attempt to reach port 22 without a valid knock is a strong scan signal, reported by Mode 1.

Design notes:
- Why a signed packet and not classic port knocking: classic port knocking uses a secret sequence of ports, which anyone watching the network can copy. A signed, single-use packet cannot be reused, and each administrator's own key shows who opened the door.
- Failing safely: the firewall rules stay in place if our program stops, so SSH stays hidden (fail-closed). Administrators can still reach the machine through its console.
- Background: Single Packet Authorization is a known technique (for example the fwknop project) and is used in Zero Trust "software-defined perimeter" designs. We write our own implementation and integrate it with the detector.

## Mode 3, Fight back: automatic response
When a scan is confirmed, the responder adds the real attacker's address to a firewall block list for 10 minutes. The dashboard shows each active block with its expiry time and an Unblock button.

Safety rules:
- Block only the real attacker named by unmasking, never decoy or spoofed addresses.
- Act only on confirmed detections, never on a single weak signal.
- Never block addresses on an allowlist, such as the administrator's computer.
- Every block expires automatically, so a mistake cannot last.
- Final implementation decision (2026-12-20): A confirmed incident can receive only one successful automatic block. Expiry, manual Unblock, leaving Fight back, or restart do not authorize another automatic block for that same incident. Failed block attempts may be retried; a new confirmed incident is eligible independently.

Unmasking is what makes automatic blocking safe. Without it, an attacker could hide among innocent addresses, or even make the system block important machines such as the router by using their addresses as decoys.

What it achieves:
- Slow scans: with one probe every 15 seconds, scanning 1000 ports takes about 4 hours. TRW decides after about 4 failed probes, so the attacker is cut off after roughly one minute and learns almost nothing.
- Fast scans: on a local network these can finish in about a second, before the block is applied. The block then stops the attacker's next steps, such as follow-up scans and login attempts.

## Our test lab
The whole lab runs on one Windows laptop with VirtualBox: we don't change Windows and we write no operating-system code. Two virtual machines and the laptop itself share a private host-only network.

| Machine | Role | Address |
|---|---|---|
| Ubuntu Server VM | The protected computer: our system, the database and the dashboard; also a small website on port 8080 and SSH on port 22 | 192.168.56.10 |
| Kali Linux VM | The "attacker" for testing: Nmap, crafted test packets (Scapy) and normal-traffic scripts | 192.168.56.20 |
| Windows laptop (host) | The legitimate administrator: holds the knock key, connects with SSH, shows the dashboard in a browser | 192.168.56.1 |

Each VM also has a NAT adapter for installing packages, which we disconnect while testing so nothing reaches the internet. Each of us builds the same lab on his own laptop (at least 8 GB of RAM), and we share code through one private Git repository. Linux runs in the VM because Hide and Fight back need two built-in Linux firewall features: rules that expire on their own, and answering exactly like an unused port. Benefits: no dependence on Wi-Fi or university networks, nothing leaves the laptop, and the demo can be shown over Zoom.

## Roles and how we split the work
| | Role A: Detection (Mode 1) | Role B: Defense and control (Modes 2 and 3, dashboard) |
|---|---|---|
| Builds | Packet capture, port tracker, rules R1 to R3, scan-type labels, unmasking, incidents, replay tool | Firewall rules, Hide (knock client and knock checker), Fight back, mode switch, database, dashboard |
| Security topics he presents | Scan detection, TRW (published research), decoys and spoofing | Signed one-time knocks, Zero Trust "default deny", the firewall, safe automatic blocking |
| Tests he runs | T1 to T9 | T10 to T18 |
| Building effort | About 10 to 12 days | About 10 to 12 days |

Together: lab setup, the shared formats, connecting the parts in main.py, tests T19 to T21, documentation, the presentation, and reviewing each other's code. Everything that changes traffic sits in Role B and goes through one file, firewall.py; Role A only reads packets. Role A turns packets into incidents; Role B stores, shows and acts on them.

Why this split: the grade is personal, so each of us owns a real security part he can present and defend; about equal building effort; parallel work from day 1 (Hide barely depends on the detector, and the dashboard and Fight back can be built with fake incidents); a clear boundary. Doron may ask either of us about any part, so we both review all the code. To choose roles: whoever prefers networking and algorithms takes A; whoever prefers web, Linux setup and crypto takes B.

Connection points (agreed before coding):
- Incidents, A to B: alerts.py calls publish(incident) every time an incident starts or changes. main.py connects it to db.save_incident(incident), which saves or updates by id, and to responder.on_incident(incident). The dashboard reads from the database.
- Knock packets, A to B: capture.py passes every UDP packet to port 40000 to knock_checker.handle_knock(packet). Until capture is ready, B feeds it from a small test sniffer.
- Mode and knocks, B to A: modes.current() returns "watch", "hide" or "fight", and knock_checker.recently_knocked(ip) returns True or False. In Hide mode, rules.py treats a port-22 attempt without a recent knock as a strong scan signal.
- The firewall, B only: only firewall.py runs nft commands. It also lets only the admin's laptop open the dashboard, in every mode: the dashboard switches modes, so the attacker must never reach it.
- Until the other side is ready: B tests with tools/fake_incidents.py, which publishes sample incidents, and A prints incidents to the terminal.

## Order of work
1. Setup, together (about 2 days): the lab on both laptops, the Git repository, the shared formats agreed, VM snapshots.
2. Build in parallel.
   - 2A, Role A: record each scan type, build replay first; capture and tracker, then R1, R2 and R3; scan types, unmasking, incidents.
   - 2B, Role B: firewall rules, then Hide (knock + checker); database and dashboard on fake incidents; mode switch, then Fight back.
3. Connect, together: wire everything in main.py and switch Role B from fake incidents to real ones.
4. Test: Role A runs T1 to T9, Role B runs T10 to T18, both run T19 to T21, then we fill the results table.
5. Finish, together: documentation (each for his own parts), the presentation, a Zoom rehearsal and a backup video.

About 15 to 20 days each in total: 3 to 4 weeks close to full-time, or 6 to 10 weeks at 2 to 3 days a week. Doron recommends submitting at 80 to 90% of the semester, before exams; teams that submit a few weeks early can fix things after the presentation.
- Tip for Role A: first record one example of each scan type with tcpdump on Ubuntu, then build the rules against those recordings with the replay tool. A slow scan takes hours to run live.
- Watch out: a wrong firewall rule can lock you out of the VM, so keep the VirtualBox console window open and take snapshots. Knocks pass only if the Windows and Ubuntu clocks match, which VirtualBox Guest Additions keeps in sync.

## Test plan
| # | Mode | Test | How | Expected result |
|---|---|---|---|---|
| T1 | Watch | Normal web traffic | Repeated requests to the website on port 8080 | No scan alert |
| T2 | Watch | Normal SSH login | The administrator logs in with SSH from the Windows host | No scan alert |
| T3 | Watch | Fast SYN scan | nmap -sS -p 1-1000 | R1 + R3 alert, labeled SYN scan |
| T4 | Watch | Fast full-connection scan | nmap -sT -p 1-1000 | R1 + R3 alert, labeled full-connection scan |
| T5 | Watch | Stealth scans | nmap -sN, -sF, -sX | R2 alert, labeled NULL / FIN / Xmas |
| T6 | Watch | Slow scan | nmap -sS -T1 (about one probe every 15 s) | R1 misses it, R3 catches it |
| T7 | Watch | Decoy scan | nmap -sS -D RND:10 | One incident naming the real attacker; decoys listed, not blamed |
| T8 | Watch | Spoofed source | Probes crafted with Scapy using another machine's address | Flagged as spoofed; that machine is not blamed |
| T9 | Watch | Repeated scan | Run the same scan twice in a row | One merged incident, not dozens of alerts |
| T10 | Hide | Attacker's view | Scan ports 1-1000 with Hide on | Website visible; port 22 looks like an unused port |
| T11 | Hide | Administrator access | Knock from the Windows host, then connect with SSH | Login works; without a knock the connection is refused |
| T12 | Hide | Knock replay | Record a valid knock on the attacker VM and send it again | Rejected and reported |
| T13 | Hide | Forged knocks | Knocks with a changed address, an old time, or no valid signature | All rejected |
| T14 | Hide | SSH probe without a knock | Connect to port 22 without knocking | Reported as a strong scan signal |
| T15 | Fight back | Slow scan | nmap -sS -T1 | Attacker blocked after a few probes; block expires after 10 minutes |
| T16 | Fight back | Decoy scan | nmap -sS -D RND:10 | Only the real attacker is blocked |
| T17 | Fight back | Allowlist | Scan from an allowlisted address | Alert raised, no block |
| T18 | All | Mode switch | Switch modes from the dashboard | Firewall rules applied or removed immediately |
| T19 | All | Restart | Restart the program | Old alerts still shown |
| T20 | All | Replay | Feed a saved recording | Same alerts every time |
| T21 | All | No permission | Start without admin rights | Clear error on the dashboard, never a fake "monitoring OK" |

During the decoy-scan tests (T7 and T16), disconnect the VMs' NAT adapter so replies to the fake addresses can't leave the laptop.

What we will measure:
- Detected / missed: for each scan test, did each rule catch it?
- False alarms: for each normal-traffic test, did any rule wrongly raise an alert?
- Detection speed: seconds (and number of probes) from the start of the scan until the alert.
- Simple counter vs. TRW: a side-by-side comparison, especially on slow scans.
- Unmasking accuracy: in decoy and spoofing tests, was the real attacker named, and was any innocent address blamed?
- Exposure with and without Hide: what the attacker's scan reveals in each mode.
- Fight back effect: how many probes and how much time the attacker gets before being blocked, and whether any innocent address was ever blocked.
- Effect of settings: how results change when we change the R1 limits.

We report results only for our lab tests and do not claim general real-world accuracy from a small lab.

## The demo over Zoom
The demo runs on Mohamed Osman's laptop, sharing the screen and explaining the defenses; Mohammed Egbaria takes remote control in Zoom and runs the attacks in Kali. The same attacker tries three times, and each mode makes it harder:
1. Watch: normal browsing and SSH raise no alert. A fast, a stealth and a slow scan are each caught, the slow one only by R3. A decoy scan gives one alert naming the real attacker.
2. Hide: the same scan now finds only the website. The admin knocks and logs in, and the knock recorded in Kali is rejected.
3. Fight back: a slow scan is cut off after a few probes, and a decoy scan blocks only the real attacker.
4. Results: show the measured numbers from our tests.

Before the demo: turn on remote control in Zoom's settings; set Kali's network adapter to promiscuous mode "Allow All" so Kali can record the knock; rehearse once; keep the replay mode and a backup video ready in case something fails live.

## What makes this project strong
- A real, working tool with three modes that build on each other: detect (Watch), reduce the attack surface (Hide) and respond (Fight back), which is defense in layers.
- Three complementary detection rules, including a published method (TRW) that catches slow scans a simple counter misses.
- Unmasking names the real attacker behind decoys, which is what makes automatic blocking safe.
- Hide applies the Zero Trust "default deny" principle, with one-time signed knocks that cannot be replayed.
- Measured results with honest reporting of misses, false alarms and limitations, in a closed and repeatable lab.

## Still to decide
- Who takes Role A and who takes Role B.
- Doron's approval of the updated plan, plus the final submission date and the presentation format.
- Keep or change the defaults in config.yaml: knock port 40000, SSH open for 30 seconds, blocks of 10 minutes.

## Role B completion update (2026-12-20)

B1–B5 and Role B practical validation are complete (418 automated tests passed, one warning; 18 practical checks passed). The T15 correction and final policy are documented in `docs/results.md`. The Git review, commit and push are done (7175fe6); submission preparation remains pending. The original joint milestones and Role A test plan remain unchanged.

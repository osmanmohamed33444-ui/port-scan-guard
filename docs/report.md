# port-scan-guard: what was built

Mohamed Osman and Mohammed Egbaria. Ben-Gurion University, Topics in Network Security (lecturer: Doron Ofek). 2026-12-23.

This report explains the system as it is in the repository: how a packet becomes an incident and a response, what each file does, the decisions made while building it, and its limits. Every measured number comes from docs/results.md. Where the code and the work plan differ, the report follows the code and says so. Section 8 describes every file in the repository, and section 10 lists the sources.

**Who built what.** Role A, detection (A1 to A8: capture.py, replay.py, tracker.py, rules.py, unmask.py, alerts.py, tools/measure.py), was built and measured by Mohamed Osman. Role B, defense and control (B1 to B5: firewall.py, guard.nft, knock_client.py, knock_checker.py, db.py, dashboard/, modes.py, responder.py), was built by Mohammed Egbaria. main.py and models.py are shared (section 5).

## 1. What the system does

Before an attack, an attacker usually scans: they try many ports to see which services answer. A scan can be fast (T3: 1000 probes in 1.4 s), stealthy (packets with flags no normal program sends) or slow (one probe every 15 s, so 1000 ports take hours). The attacker can also hide behind decoy addresses or forge another machine's address.

port-scan-guard is one Python program that protects one Linux machine, the Ubuntu VM at 192.168.56.10. It reads only packet headers, never contents, and runs in one of three modes, each including the one before:

- **Watch** detects scans with three rules (R1 fast, R2 stealth, R3 slow), labels the scan type, names the real attacker behind decoy and forged addresses, and raises one explained incident per attacker. It changes nobody's traffic.
- **Hide** adds: SSH (port 22) answers like an unused port, except to an administrator who has just sent a signed one-time knock.
- **Fight back** adds: a confirmed attacker's real address is blocked automatically for 10 minutes, never a decoy, a forged address or an allowlisted one.

In a demo, Kali (192.168.56.20) runs nmap [2] against Ubuntu. On Ubuntu, main.py runs as root and prints each incident when it starts or changes, with how many seconds after its packet it was shown. On the Windows host (192.168.56.1, the administrator) a browser shows the dashboard on port 8000: whether detection and the firewall work, the mode and its switch, the latest high-severity detection, the incidents with their evidence, and the active blocks with an Unblock button. A Reset button clears what the detector holds in memory, so the next scan is judged from scratch without restarting main.py. The page refreshes every 2 seconds, and only the administrator's address may open it.

## 2. How it is built: the path of one packet

![Figure 1. The path of one packet](packet-path.png)

*Figure 1. The path of one packet. Each box carries its step in the work plan (A for detection, B for defense) and the file that does the work. Solid arrows run for every packet; dashed arrows run when an incident starts or changes.*

For every packet:

1. **capture.py (A2)** reads the headers of each packet on enp0s8, never its contents, and turns them into a small record: the packet time, MACs, addresses, ports, TCP flags and direction. A UDP packet to port 40000 is a knock and goes to knock_checker.py (B2) instead, which may let its sender reach SSH for 30 seconds.
2. **tracker.py (A3)** adds the record to what it holds about its sender: the ports tried, our first answer at each (open or closed) and how the sender reacted. At the same time **unmask.Facts (A6)** learns, from ARP and from our own packets, which network card owns which address. These two are the only places Role A stores what it has seen.
3. **rules.py (A4)** checks the tracker's event against R1, R2, R3 and HIDE. For HIDE it asks modes.current() and knock_checker.recently_knocked().
4. **alerts.py (A7)** keeps one incident per network card. When a rule fires or something that matters changes, it builds the incident again from the two stores: rules.scan_type reads the tracker to label the scan (A5), unmask() reads the tracker and the facts to name the attacker (A6), and each rule gives its evidence for the explanation.

Then comes the one hand-off between the two halves, alerts.publish(incident):

5. **main.py** saves the incident with **db.save_incident (B3)**, then hands it to **responder.on_incident (B4)**, which in Fight back may block the real attacker through **firewall.py (B1)**, the only file that runs nft.
6. **dashboard/app.py (B3)** reads the database and serves the page. A click (a mode switch, an Unblock or a Reset) never touches the firewall: it becomes a request row in the database, which **modes.py (B4)**, inside main.py, applies within about a second.

On a recording the same chain runs, but incidents are only printed, so a replay never reaches the database or the firewall.

Detection runs on packet time, the time stored in each packet, not the clock. That is why a recording always replays to the same incidents, and why a detector that falls behind live still reaches the same results.

## 3. Role A: detection (Mohamed Osman)

### A1. Recordings first
One tcpdump recording per test, T1 to T9 (11 files in recordings/): headers only, TCP and ARP, since unmasking needs ARP. Each file also holds the operator's own SSH session, which must never alert. Every rule was built against these recordings before anything ran live, so each result can be repeated and a slow scan never has to be run again to try a change.

### A2. Capture and replay (capture.py, replay.py)
- One function, parse(), turns a packet into a record for live capture and replay alike, so a replay tests the exact live code. A record holds the packet time, MACs, addresses, ports, TCP flags and direction ("in" or "out").
- Live, records never go to the screen. The screen may be an SSH session to this machine, so printing each record would create new packets to capture, without end. main.py prints a summary line every 5 seconds instead, with the kernel's count of dropped packets.
- The capture socket gets a large receive buffer (64 MB as the kernel reports it), so a burst waits in the kernel while Scapy decodes. With Scapy's default buffer most of a fast scan was dropped.
- replay.py never hands a knock to the real knock checker: a replay must never change the firewall.

### A3. The tracker (tracker.py)
For each sender, the tracker keeps the ports it tried, when, with which kind of probe, and how each attempt ended.
- **A sender is a (claimed address, MAC) pair.** The address is a field the sender fills in, and nothing checks it; the MAC is the card that really sent the frame. Keyed by address alone, a forged scan claiming the administrator's address would mix with the administrator's own SSH session. Unmasking (A6) later groups the pairs by card.
- **Only our own RST means "closed".** Our SYN-ACK means open, our RST means closed, and only our first answer per port counts. Only the protected machine knows which of its ports are closed. An RST from the other side is something else: a scanner's reaction to our SYN-ACK, or the end of a normal session (in T2 the Windows client ends its SSH session with an RST, which must not count as a failure). A port we never answer counts as neither. Because only the first answer counts, a repeated probe can't count twice: T6 tries port 21 three times.
- Our replies are matched to attempts by address and ports, not MAC, because in a spoofed scan they go to the address's real owner. Where they went is kept as evidence of spoofing.
- After our SYN-ACK, the sender's next packet is its reaction. RST first is a half-open probe (SYN scan); ACK, then RST or FIN before any data, is a full-connection probe; data is a normal connection, no scan evidence. Each connection has its own reaction, so normal visits never hide a later scan of the same port.

### A4. The rules (rules.py)
Every number is a setting in config.yaml (docs/results.md, "Settings").
- **R1, fast scan:** 15 or more different ports from one sender within 10 seconds. Ports, not packets: a browser sends many packets to one or two ports. It fires once per burst, and again only after the sender was quiet for a whole window, so a scan running at about that rate doesn't fire over and over.
- **R2, stealth:** a probe with no flags (NULL), only FIN, or FIN+PSH+URG (Xmas). One packet is enough, because inside a normal connection every packet after the first carries ACK [3]. It fires once per sender and kind.
- **R3, TRW** (Jung, Paxson, Berger and Balakrishnan, 2004 [1]). Each sender's score starts at 1. Our first answer at each new port multiplies it by 4 if the port was closed and divides it by 4 if it was open. At 99 or more the sender is a scanner; at 0.01 or less it is normal; either decision is final. The reasoning: a normal user connects to services that exist, so most first tries succeed; a scanner guesses, so most fail. The score weighs that evidence one try at a time and has no time window at all. It decides once a sender has 4 more closed than open first tries (4^4 = 256 reaches 99, 4^3 = 64 does not).
- **Why TRW beats a counter on a slow scan.** T6 sent one probe every 15 s. R1 never saw more than 1 port in its 10-second window and missed the scan. R3 reached 256 at probe 8, 105 s in. R1 caught it only with a window of 211 seconds or more, at probe 16 after 225 s (docs/results.md, section 4).
- **HIDE:** in Hide or Fight back mode, an attempt at port 22 from an address that has not knocked recently. It fires once per sender.
- **Nothing resets while a sender keeps probing.** Each port's first answer and each R3 decision are kept, so a second scan that follows straight on from the first gives R3 nothing new. A card that sends nothing for alerts.forget_seconds (30 s) is forgotten, and its next probe starts a fresh test, so a pause between two tests is enough to clear it. The dashboard's Reset button does the same at once. 30 s is about twice the longest silence of the attacker's card in any recording (15.6 s): at 15 s or less the slow scan T6 is never caught, because its card is forgotten between its probes (docs/results.md, "One automatic block per incident").

### A5. The scan type (rules.scan_type)
The label comes from the kind of probe that reached the most ports; on a tie the stealth kind wins, since its flags prove a scan while a SYN can be a normal visit. NULL, FIN and XMAS follow from the flags alone. For SYN probes the reactions on open ports decide: a half-open probe makes it SYN, a full connection closed without data makes it CONNECT, and if both appear SYN wins (normal software sometimes closes a connection unused, but hardly ever answers our SYN-ACK with RST).

**Why it can start as UNKNOWN.** On a closed port our RST ends the attempt before the sender can react, so a SYN scan and a full-connection scan look the same there; the label has to wait for an open port. In T3 it was UNKNOWN at the first alert and SYN from probe 10; in T4 it became CONNECT from probe 28 (docs/results.md, section 3). In T8 it stays UNKNOWN, because our SYN-ACK went to the real owner of the forged address and the scanner's reaction was never seen. The label is worked out again each time, every change is published at once, and the explanation always says why it is what it is.

### A6. Unmasking (unmask.py)
- **Facts** say which card a local address belongs to, from two sources on the wire: ARP packets [4] ("this address is at this MAC") and our own outgoing packets, each sent to the card our ARP table holds for its address. The claimed source of an incoming packet is never a fact: it is the claim being tested. Addresses outside the lab network are ignored, because ARP doesn't cross a router. Every card that ever claimed an address is kept, so a conflict stays visible.
- **A card's own address** is the one address the facts pair with it one-to-one. With no facts, two addresses on one card, or one address on two cards (as in ARP spoofing), the address is contested, and nobody is blamed on it.
- **Naming.** The attacker is named only when the probes used the card's own address (T3, T7), or claimed another local address, which proves the card forges addresses (T8). Outside addresses alone prove nothing: a router passing on other people's traffic looks the same. Otherwise attacker_ip is "unknown", the incident is never confirmed, and Fight back never acts on it.
- **decoy_ips and spoofed.** When someone is named, every other address the probes claimed is a decoy; when nobody is, only those that belong to another card, the only ones known to be fake. spoofed means a claimed address belongs to another card, and that address is never blamed.

T7 named 192.168.56.20 and listed 10 of 10 decoys. T8 was flagged spoofed: 192.168.56.20 was named from Kali's ARP request, and 192.168.56.1 was listed, not blamed. No publish in any test named an innocent address (docs/results.md, section 3).

### A7. Incidents (alerts.py)
- **One incident per card, for as long as the card keeps probing.** It starts when any rule fires for any address behind a card, and later detections join it: T7's 11 addresses are one incident, and so are T9's repeated scans, which are 27 seconds apart. While the card is active a second incident would start without the evidence the tracker and the rules still hold, so there is only one. After alerts.forget_seconds of silence (30 s) the card is dropped from the tracker, the rules and the incidents, and its next probe starts a new incident with a new id — which Fight back may block again. The A6 facts, which card owns which address, are kept: they describe the network, not the attack, so a returning scanner is named at once.
- **Strong evidence** is R3, or R1 together with R2 or HIDE. R2 and HIDE can each fire on one packet, and R1 alone means most of its ports were open or unanswered, so none of them is enough alone. **confirmed** means strong evidence and a named attacker. It is worked out again at every publish, so it goes back to False if a later fact contests the attacker. **severity** is high with strong evidence, medium for R1 or R2 without it, and low for HIDE alone, "most likely an administrator who forgot to knock".
- **A difference from the plan.** The work plan calls a port-22 attempt without a knock "a strong scan signal". In the code it raises an incident, but alone it is low severity and never confirmed, so Fight back never blocks an administrator who forgot to knock. It is strong only together with R1.
- **Publishing** runs on packet time only, so a replay always gives the same incidents. An incident is published at once when it starts and when its rules, scan type, unmasking, severity or confirmed change. Growing counts (last seen, ports tried) go out at most once every 10 seconds (alerts.update_seconds) and at the end of the run. Every publish has the same id, a uuid5 of the card and the start time, so a replay gives the same ids and the database updates one row.
- **The explanation** says "possible scan" and gives each rule with its evidence, the scan type with its reason, and the unmasking with its sources.

### A8. Measurement (tools/measure.py)
tools/measure.py runs the real chain (alerts.Detector, as main.py --replay builds it) over every recording, checks each against its expected result, and writes the tables in docs/results.md. It never calls alerts.publish, so it can't reach the database or the firewall, and it only reads config.yaml. The live half (2026-11-30) ran every test again with main.py live and tcpdump recording beside it (recordings/live/), measured by the same tool.

## 4. Role B: defense and control (Mohammed Egbaria)

Everything that changes traffic is Role B's and goes through one file, firewall.py; Role A only reads packets. This section describes Role B's code as it is in the repository. Its practical checks are reported in docs/results.md as aggregate counts (18 of 18 passed), without per-check transcripts, so they can't be verified here one by one.

### B1. The firewall (firewall.py, guard.nft)
- **One nft table, inet guard,** rebuilt from guard.nft at every start of main.py [8]. firewall.py is the only file that runs nft. It needs root, checks that every address is IPv4 before it reaches an nft command, and applies each change as one atomic script.
- **Three sets:** blocked and knocked hold addresses, each with its own expiry, which the kernel enforces even if the program has stopped; hidden_ports holds port 22 while Hide is on and is empty otherwise.
- **The rules, in order** (anything they don't match is accepted):
  1. A blocked address is dropped. This rule comes first, so even the attacker's open connections stop.
  2. Packets of a connection already open are accepted, so an administrator's SSH session outlives the 30-second knock permission.
  3. The dashboard port is accepted from admin_ips and dropped for everyone else.
  4. Port 22 is accepted from an address in knocked.
  5. Anything else to a hidden port gets a TCP reset.
- **Why port 22 answers like an unused port.** The kernel answers a SYN to a port where nothing listens with a TCP reset [3]. Rule 5 answers port 22 the same way, so a scan reports it closed, like the unused ports around it; a drop would show it as "filtered" and make it stand out. Whether the firewall's reset matches the kernel's own byte for byte is not checked in the repository. The reset is sent by this machine, so capture sees it as one of our replies and tracker.py should count port 22 as closed; the recordings hold no Hide traffic, so this was not measured.
- The rules are not loaded at boot (a B1 decision, docs/progress.md).

### B2. Hide: the signed knock (knock_client.py, knock_checker.py)
- This is Single Packet Authorization, as in the fwknop project [5], applying Zero Trust's "default deny" [6]: every sender is a stranger until it proves who it is.
- Each administrator has an Ed25519 key pair [7], made with knock_client.py --new-key NAME. The private key stays on the administrator's computer (keys/); the public key goes to the protected machine (admin_keys/). Both folders are git-ignored.
- A knock is one UDP packet to port 40000: the text "name|address|time|nonce" and its signature. Nothing listens there, so the port looks closed; capture.py reads the packet and passes it to knock_checker.
- **The four checks, and what each stops:**
  1. Signed with an allowed administrator's key: stops forged, modified and unsigned knocks. Changing the address in the text breaks the signature.
  2. Time within the last 30 seconds: stops a recorded knock sent again later.
  3. A nonce never seen before: stops a recorded knock sent again within those 30 seconds.
  4. The address in the text equals the packet's source: stops a recorded knock sent from another machine. A captured knock can only ever open SSH for the address that signed it.
- The code adds two time checks to the plan's four. A knock may be at most 2 seconds ahead of this machine's clock (knock.max_future_skew), and a knock signed before the program started is refused, because nonces live only in memory and a restart forgets them.
- On success, firewall.allow_ssh puts the address in knocked for 30 seconds, and knock_checker remembers it, so the HIDE rule ignores that address meanwhile. Each rejected knock is printed with its reason. tools/t13_forge.py and tools/t13_admin.py send the forged knocks of test T13.

### B3. The database and the dashboard (db.py, dashboard/)
- **SQLite,** one file, five tables: incidents, blocks, mode_changes, status (the latest report of the detector and of the firewall) and requests (clicks waiting for main.py). Each function opens its own short connection, because main.py (as root) and the dashboard (as a normal user) share the file. save_incident updates by id and keeps the action Role B set when Role A publishes the incident again without one.
- **The dashboard** (FastAPI) serves one page and one JSON state, and takes three requests, a mode switch, an Unblock and a Reset, each of which only writes a request row. It refuses every address not in admin_ips, even when the firewall rules are not loaded. It never shows a false "OK": the detector counts as running only if it reported in the last 10 seconds (dashboard.stale_seconds), and main.py reports with each 5-second summary. The page asks for the state every 2 seconds and puts every value in as text, never as HTML, because addresses and explanations come from the network.
- After the handoff, Mohamed Osman reworked how the page presents incidents and blocks (commit 0ff0903): rules and scan types in plain words, the explanation split into its parts, a time-left bar for each block. On 2026-12-23 he added the Reset button, its request (POST /api/reset) and a panel showing the latest high-severity detection (commit 8eb96aa). The server, the rest of its API, the admin check, the health logic and the request flow are Mohammed Egbaria's, unchanged; the Reset request travels through his request flow.

### B4. The mode switch (modes.py) and Fight back (responder.py)
- **How a mode switch travels.** The dashboard runs without root, so it never touches the firewall. A click writes a request row. A thread inside main.py (modes.serve_requests) reads pending requests about once a second, applies them, and writes the result back for the page ("Waiting for main.py", "Done" or "Failed"). Each switch changes the firewall first, then the in-memory mode that rules.py reads, then the database. If nft refuses, nothing else changes, so the database always says what the firewall really does. Leaving Fight back ends every active block. At start, main.py restores the last saved mode, and cancels any request made while it was stopped ("not applied: main.py was not running"), so a click never takes effect long after it was made.
- **Reset travels the same way.** modes.reset_detector runs a function main.py hands to modes.py at start, Detector.forget_all, which forgets every machine the detector holds in memory. It never touches the firewall, the saved incidents, the blocks or the mode, so protection does not drop while it happens. It does not end a block either: an address that is still blocked is not blocked again, so to show a fresh block after a Reset, end the old one with Unblock first.
- **When Fight back blocks.** responder.on_incident blocks only if the mode is fight; the incident is confirmed; attacker_ip is a real IPv4 address (never "unknown"), not one of the incident's decoys, and not in admin_ips, the allowlist or the protected address; the address is not blocked already; and this incident has not been blocked before. A block lasts 10 minutes (fight_back.block_minutes) and the kernel ends it. It is saved in the database first, then applied; if nft fails, it is marked "block failed" and the dashboard shows why.
- **One successful automatic block per incident.** A failed block may be retried after new activity, but expiry, Unblock, leaving Fight back or a restart never allow a second automatic block for the same incident. The reason (docs/results.md, T15): under the earlier rule, ordinary web traffic after a block expired updated the old confirmed incident and blocked the address again, and a false re-block was judged worse than a missed one. The trade-off: an attacker whose block has ended is not blocked again while the same incident lasts. Since 2026-12-21 that incident ends after alerts.forget_seconds of silence (30 s), so an attacker who goes quiet and comes back is blocked again without restarting main.py. One who keeps scanning without a pause still gets only the one block, which is the deliberate half of the trade-off.
- After a restart in Fight back, responder.restore puts each saved block back for the time it has left; in another mode it ends them. (An early B1 note in docs/progress.md says a restart clears blocks; B4 changed that.) Unblock, from the dashboard, ends a block at once and records "unblocked by admin".

## 5. Where the two halves meet

- **models.Incident** is the one shared record: id, attacker_ip, attacker_mac, target_ip, first_seen, last_seen, rules, scan_type, ports_tried, sample_ports, severity, confirmed, explanation, decoy_ips, spoofed and action. Role A fills every field except action, which Role B sets ("blocked until ..."). No field changed during the integration.
- **main.py** connects the parts. Mohamed Osman wrote it for Role A's chain (A7 and A8: the live and replay paths); Mohammed Egbaria added the defense steps at B4. Live, as root, it first loads the firewall rules and restores the saved mode and blocks (modes.start), and stops with a clear reason if it can't. Then it builds the Detector, hands its forget_all to modes.py for the Reset button, and capture.run_live feeds each record to the Detector, each knock packet to knock_checker, and each summary line to the database as the detector's heartbeat. Each published incident goes to alerts.publish, which prints it, then to defend(): db.save_incident, then responder.on_incident. An incident that could not be saved is not acted on. When main.py stops, the dashboard's status says so, and the Detector publishes what it was still holding back.
- **The other connection points,** agreed before coding (docs/work-plan.md): rules.py asks modes.current() and knock_checker.recently_knocked(ip) at each port-22 attempt, and capture.py passes every UDP packet to port 40000 to knock_checker.handle_knock.
- **The reset connection** (2026-12-23): main.py hands modes.py one function, Detector.forget_all, through modes.use_detector, so a Reset request can clear the detector's memory. modes.py knows nothing else about Role A, and a reset never touches the firewall, the saved incidents or the mode.
- **Why a replay never reaches the responder.** python main.py --replay builds the Detector with a fixed mode, no knocks, and alerts.show as its publish, which only prints; replay.py passes any knock in a recording to a stand-in that only logs it. So a replay touches neither the database nor the firewall, and gives the same incidents every time (T20: identical outputs, database unchanged).

## 6. What was measured

Every number here is from docs/results.md; the pointers say where.
1. **Every test gave its expected result, from the recordings and live** (section 1): no incident for T1 and T2, and exactly one incident naming 192.168.56.20 for each scan. No live run lost a packet ("What our recordings can't show", item 2).
2. **TRW caught the slow scan the counter missed** (section 4). In T6, R1 never counted more than 1 port in 10 s, while R3 fired at probe 8, 105 s in, in both runs. In every scan R3 fired before R1, after 4 to 8 ports, where R1 needs 15. Against nmap the slow scan always takes 8 probes, because nmap tries a set of well-known ports first and in T6 that set held both open ports: 105 s rather than the work plan's "roughly one minute" (item 3).
3. **Unmasking named the real attacker and blamed nobody** (section 3): T7 listed 10 of 10 decoys, and T8 was flagged spoofed with 192.168.56.1 not blamed.
4. **First alerts were on screen fast; updates under floods were not** (item 1). Live, every first alert appeared 0.006 to 0.18 s after its packet. During T7's flood the one CPU fell about 11 s behind, so the 1000-port update appeared 8.16 s after its packet.
5. **Forgetting and Reset worked live** ("Forgetting and Reset, checked live", 2026-12-23). Three scans with gaps of 6 s and 29 s stayed one incident. A scan 7 s after pressing Reset, and one after 97 s of silence, each started a new incident, confirmed again from scratch, without restarting main.py.

**The automated tests.** python -m pytest runs 443 tests in 18 files and needs no root and no network; section 8 lists them by area. There were 418 at Role B's handoff; forgetting idle machines added 13 and the Reset button 12. Role B's 18 practical checks were reported as passed, and T19 to T21 passed ("Role B: final validation", "Joint integration validation").

## 7. Limitations

Gathered from docs/results.md, docs/progress.md and README.md; the last group comes from reading the code.

**Detection**
- **Nothing resets while a card keeps probing.** Each port's first answer and each R3 decision last until the card has been silent for alerts.forget_seconds (30 s). A scan that follows straight on from another gives R3 nothing new, so a test either pauses for that long or presses Reset on the dashboard. (progress A4; results item 8)
- **A scan slower than one probe every 30 s is never caught.** Its card is forgotten between probes, so R3's score never builds up: nmap -T0, about one probe every five minutes, is out of reach, as it nearly was at 300 s. forget_seconds trades this for blocking a returning attacker without a restart; outside a lab demo it should be far higher. (results "One automatic block per incident")
- R3 would call a normal user who tries 4 different closed ports a scanner, and confirm them; neither normal-traffic test has such a user. (results item 4)
- A port-22 attempt without a knock is, alone, low severity and never confirmed (A7): in Hide mode it is reported, but not blocked unless another rule fires too.
- Unmasking works on the local network only, since routers replace the MAC, and an attacker who also fakes the MAC can hide which address is theirs (work plan). Decoys inside the lab network and forged ARP were tested only with hand-made records; a faked MAC and nmap's idle scan were never recorded. (results item 6)

**Measurement**
- **T1 and T2 are too thin for a false-alarm rate.** Each touches one port, so the result is "no false alarm in two simple cases", not a rate. (results item 4)
- **The recordings hold no knocks** (tcpdump's filter was "tcp or arp"), so Hide can only be replayed as "nobody knocked". Hide and Fight back were tested only live, by Role B. (results item 7)
- Each test ran once from a recording and once live, and nmap shuffles its ports, so the probe at which R3 decides varies. (results item 3)
- No recording has a scan that only R1 catches; R1's own case is tested only with hand-made records. (results item 5)
- One test per file: T6 covers 22 ports in 6 minutes, not the 4-hour scan of 1000 ports. (results item 8)
- Role B's practical checks are aggregate counts, without per-check transcripts. (results, Role B)
- The live .txt outputs print UTC clock times, from before the VM's clock moved to Israel time; the numbers are unaffected. (recordings/README.md)

**Running live**
- **One CPU under floods.** During T7's flood the detector decoded only about 100 packets a second and fell about 11 s behind, so updates appeared up to 8.16 s late. First alerts did not, since they need only the first packets. (results item 1)
- **Ctrl+C during an update.** Ctrl+C can stop main.py in the middle of handling an incident; in T4 and T5 NULL it cut off the printing of the last update. Since the integration that handling also saves the incident and may block, so a stop can interrupt those too. A graceful stop was deferred, as the work plan does not require it. (results "Live runs"; progress "Still open")
- Ctrl+Z only freezes main.py: it detects nothing and applies no clicks, and the dashboard reports the detector not running. A frozen dashboard keeps port 8000. (README)
- data/ belongs to whichever program opens the database first. If sudo main.py is first, the dashboard can't save clicks until the folder is given back to the normal user; README has the command. (README)

**Defense**
- **One automatic block per incident.** An attacker who keeps scanning after a block ends is not blocked again, because it is still the same incident. One who stops for alerts.forget_seconds (30 s) and comes back gets a new incident, and that one may be blocked. This is deliberate, to avoid the false re-blocks of T15 while still letting a returning attacker be stopped. (results; progress "Decided")
- **The Hide lockout.** The nft table outlives main.py. If main.py stops in Hide or Fight back mode, port 22 keeps answering with a reset, but nothing reads knocks any more, so even a valid knock opens nothing. Unless an SSH session was already open, the machine can only be reached from its own console (sudo nft delete table inet guard). This follows from a deliberate rule, not an oversight: CLAUDE.md (section "Hide: signed one-time knock") says "Fail closed: if our program stops, the firewall rules stay and SSH stays hidden", and the work plan accepts that administrators then use the console. Dropping the table on exit would avoid the lockout but give up fail-closed. (progress "Still open", found live on 2026-12-21)
- The other side of that decision: the rules are not loaded at boot, so after a reboot nothing is hidden or blocked until main.py starts. (progress B1)
- IPv4 only, as scoped: blocked and knocked hold IPv4 addresses.

**Found in the code, not written down before**
- An unexpected error inside the detector during live capture is caught by Scapy's sniff, which logs a warning and closes the capture socket. run_live's next read of the kernel's counters then fails on the closed socket, so main.py stops and records that OSError instead of the original error, which appears only in Scapy's warning line.
- responder.py writes a clock time into the action text ("blocked until ...") in the protected machine's timezone, while the page shows every other time in the browser's. When they differ, one box shows two different clocks. Found on 2026-12-21, and avoided by putting the VM in the administrator's timezone.
- knock_checker loads the public keys once, at the first knock; a key added later needs a restart of main.py.
- Rejected knocks are printed in main.py's terminal only; the dashboard doesn't show them.
- Rule 3 drops the dashboard port for everyone outside admin_ips, so a scan from elsewhere sees port 8000 as "filtered", unlike unused ports, which answer "closed". It shows that a rule is there, not what is behind it.
- The dashboard's incident rows can be clicked, but not reached with the keyboard.

## 8. Every file, and what it does

Each entry says what the file does, what goes in and what comes out, and who uses it. A is detection (Mohamed Osman) and B is defense and control (Mohammed Egbaria), with the work-plan step in brackets.

### Shared

**main.py** (both). Starts the program and connects the parts. Live, as root, it loads the firewall rules and the saved mode (start_defense, through modes.start), builds the Detector, hands its forget_all to modes.py for the Reset button, and runs capture.run_live. Every published incident goes first to alerts.publish, which prints it with how late it was shown, then to defend(): db.save_incident, then responder.on_incident. With --replay FILE [--mode M] it runs the same Detector on a recording, with a fixed mode and no knocks, and only prints, so a replay never reaches the database or the firewall.

**models.py** (both). The one shared record, Incident: id, attacker_ip, attacker_mac, target_ip, first_seen, last_seen, rules, scan_type, ports_tried, sample_ports, severity, confirmed, explanation, decoy_ips, spoofed and action. Role A fills every field but action, which Role B sets. No field changed during the integration.

**config.yaml** (both). Every number the program uses, so none is written into the code: the lab's addresses and network card, R1's window and port count, TRW's factor and thresholds, how often a growing incident is published again (alerts.update_seconds) and when a silent machine is forgotten (alerts.forget_seconds), the knock port and how long SSH stays open, how long a block lasts and the allowlist, the database file, and when the dashboard counts the detector as stopped.

### Role A: detection

**capture.py** (A2). parse() turns one packet into a record, a TcpRecord or an ArpRecord, holding only header fields; live capture and replay both use it, so a recording tests exactly the live code. run_live() opens a capture socket on enp0s8 with a large receive buffer and a kernel filter that passes TCP, ARP and knocks only. It hands each record to the Detector and each UDP packet to port 40000 to knock_checker.handle_knock, and every 5 seconds gives main.py a summary line with the kernel's count of dropped packets, which main.py also saves as the detector's heartbeat.

**replay.py** (A2). Reads a .pcap file through parse() and gives back the same records, in order. A knock inside a recording goes to ignore_knock, which only logs it, never to the real knock checker: a replay must never change the firewall.

**tracker.py** (A3). For each sender, the pair (claimed address, MAC), it keeps the ports tried, the kind of each probe, our first answer at each port (SYN-ACK open, RST closed) and how the sender reacted after a SYN-ACK: RST first is a half-open probe, ACK and then RST or FIN before any data is a full connection, data is normal use. update(record) returns an Event for the rules ("attempt", "answer" or "reaction"), or None. forget(mac) drops a machine that went quiet.

**rules.py** (A4, A5). Rules.check(event) runs R1, R2, R3 and HIDE on each event and returns the detections; Rules.evidence(sender) gives each fired rule's current numbers for the explanation; Rules.forget(mac) clears a machine. scan_type(senders) works out the label (SYN, CONNECT, NULL, FIN, XMAS or UNKNOWN, with the reason) from the tracker each time it is asked, and stores nothing. Every number comes from config.yaml.

**unmask.py** (A6). Facts learns which card owns which local address, from ARP packets and from our own outgoing packets, and keeps every card that ever claimed an address. card_senders() gathers the senders behind one card; unmask() names the real attacker only when the facts pair the card with exactly one address, lists the decoys and sets spoofed, or names nobody, which A7 writes as "unknown".

**alerts.py** (A7). Detector.handle(record) runs Role A's chain on one record: the idle check, the tracker, the facts, the rules, then Alerts. Alerts keeps one incident per card, builds it again from the stores when it starts or changes, decides severity and confirmed, and publishes at once when something that matters changes and at most every alerts.update_seconds for growing counts. Detector.forget_all() does the Reset button's work. show() prints an incident; publish() is the live connection point.

### Role B: defense and control

**guard.nft** (B1). The firewall's rules, loaded as one table, inet guard: three sets (blocked and knocked, each address with its own expiry, and hidden_ports) and the five rules of section 4, B1, in order.

**firewall.py** (B1). The only file that runs nft. load() rebuilds the table from guard.nft; set_hide() fills or empties hidden_ports; allow_ssh(ip, seconds) puts an address in knocked; block(ip, seconds) and unblock(ip) manage blocked; list_blocks() reads it back. It checks that every address is IPv4 before it reaches a command, and raises FirewallError with nft's own message when nft refuses.

**knock_client.py** (B2). Runs on the administrator's computer. knock_client.py --new-key NAME makes an Ed25519 key pair: the private key stays in keys/, and the public key is copied to admin_keys/ on the protected machine. knock_client.py NAME SERVER signs "name|address|time|nonce" and sends it as one UDP packet to port 40000.

**knock_checker.py** (B2). handle_knock(packet) applies the four checks (an allowed signature, a fresh time, an unused nonce, and the address in the text equal to the packet's source), prints the reason for any refusal, and on success calls firewall.allow_ssh. recently_knocked(ip) tells rules.py whether an address has knocked within the last 30 seconds, so HIDE leaves it alone.

**modes.py** (B4). Holds the current mode in memory, because rules.py asks for it on every packet (current()). start() loads the firewall, restores the saved mode and blocks, and cancels requests left from before; set_mode() switches in a fixed order, the firewall first, then memory, then the database. serve_requests() runs in a thread inside main.py and applies the dashboard's requests about once a second: a mode switch, an Unblock, or a Reset through reset_detector().

**responder.py** (B4). Fight back. on_incident(incident) blocks the real attacker only when every safety condition of section 4, B4 holds; unblock() and clear_all() end blocks (an administrator's Unblock, or leaving Fight back); restore() puts saved blocks back after a restart in Fight back. One lock lets the capture thread and the request thread use it safely.

**db.py** (B3). SQLite, one file, five tables: incidents, blocks, mode_changes, status and requests. save_incident() saves or updates by id and keeps the action Role B set; set_status() and status() carry the detector's and the firewall's health to the dashboard; add_request(), pending_requests() and finish_request() carry the dashboard's clicks to main.py. Every function opens its own short connection.

**dashboard/app.py** (B3). The web server (FastAPI). GET / serves the page; GET /api/state returns everything the page shows, with each part's health worked out so it never shows a false "OK"; POST /api/mode, /api/unblock and /api/reset only write a request row. It refuses every address not in admin_ips.

**dashboard/index.html** (B3). The page, in HTML and JavaScript. It asks for /api/state every 2 seconds and shows the health of the detector and the firewall, the latest high-severity detection, the mode switch and the Reset button, the incidents with their full evidence, and the active blocks with their time left and an Unblock button. Every value from the network is put in as text, never as HTML.

### Tools

**tools/measure.py** (A8). Runs the real Detector over every recording, checks each against its expected result, and writes the generated tables of docs/results.md. It never calls alerts.publish, so it can't reach the database or the firewall.

**tools/fake_incidents.py** (B3). Saves sample incidents into the database, so the dashboard could be built before the detector was ready. It never writes a status row, so the dashboard still says the detector is not running.

**tools/t13_forge.py and tools/t13_admin.py** (B2). Send knocks with each kind of tampering, including those only the administrator's key can sign, to check that knock_checker refuses each one with its own reason.

### The tests

python -m pytest runs 443 tests from 18 files: 306 test functions, some of which run once per recording or per case. None needs root or the network. nft is replaced by a stand-in that records the commands it would have run, and tests/lab.py holds the lab's addresses and reads each recording once per run.

| Area | Files | Test functions |
|---|---|---|
| Capture and replay | test_capture.py | 19 |
| The tracker | test_tracker.py | 23 |
| The rules and the scan type | test_rules.py | 48 |
| Unmasking | test_unmask.py | 21 |
| Incidents | test_alerts.py | 32 |
| Forgetting idle machines | test_forget.py | 13 |
| The Reset button | test_reset.py | 10 |
| Measurement | test_measure.py | 16 |
| Knocks | test_knock.py and two files of replayed and forged knocks | 29 |
| The firewall | test_firewall.py | 9 |
| The mode switch | test_modes.py | 18 |
| Fight back | test_responder.py | 25 |
| Saving an incident and acting on it | test_defend.py | 12 |
| The database | test_db.py | 14 |
| The dashboard | test_dashboard.py | 16 |
| The shared record | test_models.py | 1 |

## 9. A reader's guide

| Question | Where to look |
|---|---|
| What was planned, and why | docs/work-plan.md |
| Every measured number | docs/results.md |
| What we present, and how the demo runs | docs/presentation.md |
| What was built when, and the decisions along the way | docs/progress.md |
| How to install and run it | README.md |
| What each recording holds | recordings/README.md |
| How a packet becomes a record | capture.py, replay.py |
| Open or closed, and how the sender reacted | tracker.py |
| When each rule fires; the scan type | rules.py |
| Who really sent the packets | unmask.py |
| Severity, confirmed, when an incident is published | alerts.py |
| How the tables in docs/results.md are made | tools/measure.py |
| The shared incident record | models.py |
| How the parts connect, live and on a recording | main.py |
| The firewall rules and sets | guard.nft, firewall.py |
| Knocks: making, sending, checking, forging for T13 | knock_client.py, knock_checker.py, tools/t13_forge.py, tools/t13_admin.py |
| The mode switch | modes.py |
| When an attacker is blocked, and for how long | responder.py, config.yaml |
| What is saved | db.py |
| The dashboard | dashboard/app.py, dashboard/index.html |
| Forgetting idle machines, and the Reset button | alerts.py (Detector), modes.py, dashboard/ |
| What every file does | section 8 |
| Every setting | config.yaml |

## 10. References

1. J. Jung, V. Paxson, A. W. Berger and H. Balakrishnan. Fast Portscan Detection Using Sequential Hypothesis Testing. Proceedings of the IEEE Symposium on Security and Privacy, 2004, pp. 211-225. The source of R3 (TRW).
2. G. F. Lyon. Nmap Network Scanning: The Official Nmap Project Guide to Network Discovery and Security Scanning. Insecure.Com LLC, 2009. https://nmap.org/book/. The scan types, decoys (-D) and the idle scan.
3. W. Eddy (ed.). Transmission Control Protocol (TCP). RFC 9293, IETF, 2022. Why a closed port answers with a reset, and why every packet after the first in a connection carries ACK.
4. D. C. Plummer. An Ethernet Address Resolution Protocol. RFC 826, IETF, 1982. ARP, which unmasking reads.
5. M. Rash. fwknop: Single Packet Authorization. https://www.cipherdyne.org/fwknop/. The idea behind the signed knock.
6. S. Rose, O. Borchert, S. Mitchell and S. Connelly. Zero Trust Architecture. NIST Special Publication 800-207, 2020. "Default deny", which Hide applies.
7. S. Josefsson and I. Liusvaara. Edwards-Curve Digital Signature Algorithm (EdDSA). RFC 8032, IETF, 2017. Ed25519, which signs the knocks.
8. The netfilter project. nftables. https://wiki.nftables.org/. The firewall: sets whose entries expire on their own, and the TCP reset that makes port 22 look unused.
9. The software used: Python 3, Scapy (https://scapy.net), cryptography (https://cryptography.io), FastAPI (https://fastapi.tiangolo.com) and SQLite (https://www.sqlite.org).

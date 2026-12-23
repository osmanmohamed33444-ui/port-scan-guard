# Presentation and demo

Mohamed Osman and Mohammed Egbaria. Ben-Gurion University, Topics in Network Security (lecturer: Doron Ofek).

What we present, who says what, and exactly how the live demo runs. Every number here comes from
docs/results.md; the commands are the ones the tests actually used (recordings/README.md and
docs/results.md, "Live runs").

**Provisional until Doron confirms the format.** The structure and timings below are our own
assumption: about 36 minutes before questions. If he asks for less, cut in this order: the stealth
scan and the normal-traffic check in round 1, slide 8 to half a minute, slide 12 to one minute. Never
cut slide 5 (TRW) or the slow scan in round 1: together they are the research result.

## Who presents what

The grade is personal, so each of us presents the security topics he built and can defend to any
depth. Both of us have read all the code and can answer about either half.

| | Mohamed Osman (Role A) | Mohammed Egbaria (Role B) |
|---|---|---|
| Slides | 1, 2, 4-7, 12, 13; 3 and 14 together | 8-11; 3 and 14 together |
| Security topics | Scan detection, TRW (published research), decoys and spoofing | Signed one-time knocks, Zero Trust "default deny", the firewall, safe automatic blocking |
| In the demo | Shares the screen, drives Ubuntu and the dashboard, explains what the defender sees | Takes remote control in Zoom and runs the attacks from Kali |

Since the Role B handoff (2026-12-20) Mohamed Osman carries Role B's side of the repository, so he
can also answer about firewall.py, modes.py and responder.py if Mohammed is asked something and
wants a second voice. Who *built* each part stays as the table says, and docs/report.md says it too.

## How the talk runs

Slides open each part, the live demo proves it, and the slides never all come first. Each of us owns
complete blocks: his explanation, then his demo.

| Part | Who | Slides | Then live | About |
|---|---|---|---|---|
| 1. Opening | Mohamed; both on slide 3 | 1, 2, 3 | - | 4.5 min |
| 2. Watch | Mohamed | 4, 5, 6, 7 | round 1 | 13.5 min |
| 3. Hide | Mohammed | 8, 9, 10 | round 2 | 9 min |
| 4. Fight back | Mohammed | 11 | round 3 | 5 min |
| 5. Close | both | 12, 13, 14 | round 4, the replay command | 4.5 min |

**Where the slides are used.** Parts 1 and 5 are slides only. Parts 2, 3 and 4 each start on slides
and then leave them for the live machines; during a round the "slide" is the screen itself: the
dashboard in the browser, the Kali window and Ubuntu's tmux. The deck is already in this order, so we
simply leave it at three points and come back.

**Switching over Zoom.** Share the entire screen, not the PowerPoint window, so moving to the VMs is
Alt+Tab with no re-sharing. With one laptop screen the presenter view would be shared too, so run the
slideshow normally and keep the speaker notes on paper or a phone. Arrange the live windows before
starting, so each switch lands on something readable.

## Slide plan

For each slide: the single message, then what we say. Keep one message per slide; the detail lives in
docs/report.md and the numbers in docs/results.md.

Since 22 December the deck shows how the system is built (slides 3, 7 and 10). The old incident slide
was dropped, because round 1 shows a real incident on the dashboard, and the limits of detection joined
the costs on slide 12. Still 14 slides.

**1. Title and the problem (A, 1 min).**
Message: before an attack comes reconnaissance, and reconnaissance is visible.
Say: an attacker who wants in first asks which doors exist. That asking is traffic, and traffic we can
read. Our project detects that asking, hides the door that matters most, and can shut the attacker out.

**2. What we built, in one picture (A, 1.5 min).**
Message: one Python program, three modes, each including the one before.
Show the pipeline from docs/report.md section 2 (card -> capture -> tracker -> rules -> incident ->
response -> database -> dashboard). Name the three modes and what each adds: Watch detects and
explains, Hide makes SSH invisible without a signed knock, Fight back blocks a confirmed attacker for
10 minutes. Say that detection always runs because it only observes; anything that changes traffic is
switched on deliberately.
Then say in one breath how capture works, because nothing later explains it: we read headers only;
live traffic and our recordings go through the same parsing function, so every number measured
offline is a statement about the live system; and our first live scan lost 82% of its packets to a
too-small buffer - after the fix, zero dropped in every test.

**3. How it runs (both, 2 min).**
Message: two programs, one database between them, and the firewall in the kernel.
The runtime picture: Windows on the left (the browser, the knock client), Kali on the right, Ubuntu
in the middle. On Ubuntu, main.py runs as root (capture through alerts, then the response) and the
dashboard as a normal user; the only thing they share is a SQLite file. Mohamed takes the left half,
Mohammed the right. Four points, one per card at the bottom:
- the dashboard cannot touch the firewall: a click is a request row that main.py applies;
- the firewall table lives in the kernel, so blocks expire on their own and Hide fails closed;
- only firewall.py ever runs nft;
- the Incident record is the contract between the two halves, and it never changed.

**4. The three detection rules (A, 1.5 min).**
Message: three rules, because one kind of rule cannot catch three kinds of scan.
- R1, counting: 15 or more different ports from one sender in 10 seconds. Ports, not packets, because
  a browser sends many packets to one or two ports.
- R2, strange flags: no flags (NULL), only FIN, or FIN+PSH+URG (Xmas). One packet is enough, because
  inside a normal connection every packet after the first carries ACK.
- R3, TRW: a score, no clock at all. Explained on the next slide.

**5. TRW, and why a counter cannot catch a slow scan (A, 3 min). The research slide.**
Message: counting needs a time window; a patient attacker just goes slower than the window.
Jung, Paxson, Berger and Balakrishnan, 2004, "Fast Portscan Detection Using Sequential Hypothesis
Testing". A normal user connects to services that exist, so almost every first try succeeds; a
scanner guesses, so most fail. Each sender's score starts at 1, a new port that turns out closed
multiplies it by 4, an open one divides it by 4. At 99 it is a scanner, at 0.01 it is normal. So it
needs 4 more closed than open first tries, whenever they arrive: 4^4 = 256 passes 99, 4^3 = 64 does
not. The paper detected scanners of many machines; we adapted it to one machine's many ports.
The number to quote (T6, one probe every 15 seconds): **R1 never saw more than 1 port in its window
and missed the scan entirely. R3 fired at probe 8, 105 seconds in.** R1 catches it only with a window
of 211 seconds or more, and then at probe 16, 225 seconds in.

**6. Naming the real attacker (A, 2 min).**
Message: the sender's address is a claim; the network card is a fact.
Nmap can send every probe from several invented addresses (`-D RND:10`) or claim an innocent
machine's address. A detector that trusts the address raises 11 alerts, or blames the wrong machine
and, in Fight back, blocks it. On a local network every frame also carries the card that physically
sent it, and nmap does not change it. We group by card, learn which address each card really owns
from ARP and from our own replies, and name the attacker only when the facts pair address and card
one-to-one. Otherwise the attacker is "unknown", the incident is never confirmed, and Fight back
never acts.
Numbers: **T7, 10 of 10 decoys listed, one incident, the real attacker named. T8, flagged spoofed:
192.168.56.20 named from its own ARP request, 192.168.56.1 listed and not blamed. No alert in any
test ever named an innocent address.**

**7. Role A in five files (A, 2 min).**
Message: how detection is built - five files, one decision each.
capture.py and replay.py (A2): one parser for live and replay, and packet time, not the clock.
tracker.py (A3): a sender is the claimed address with the card; only our own reset means closed.
rules.py (A4, A5): every decision final, every number from config.yaml. unmask.py (A6): named only on
a one-to-one pairing, otherwise "unknown". alerts.py (A7): confirmed means strong evidence and a named
attacker. On the right, the decision logic of R3 as rules.py runs it, with the bookkeeping lines left
out; if asked where `s` comes from, it is the sender's own TRW state, fetched with
`self.senders.setdefault(...)`. Close on the proof line: 431 tests, 11 recordings, and a replay that
reproduces every published number byte for byte.
**Then live: round 1.**

**8. Hide: why SSH (B, 1.5 min).**
Message: the door that gives away the whole machine should not be visible to strangers.
Whoever gets through SSH usually owns the machine, so it draws password guessing and attacks on bugs
in the SSH software itself. Only administrators need it. This is Zero Trust "default deny": every
sender is a stranger until it proves otherwise. The public website stays visible; port 22 answers
exactly like an unused port, so it does not stand out in a scan.

**9. The signed one-time knock (B, 2.5 min).**
Message: a secret you can copy is not a secret; a signature you cannot replay is.
Classic port knocking uses a secret sequence of ports, which anyone watching the wire can copy. Ours
is one signed UDP packet to a port where nothing listens: "name|address|time|nonce" plus an Ed25519
signature. The private key never leaves the administrator's computer; the public key on the
protected machine can only check signatures, so it is harmless if leaked. Four checks, and name what
each one stops:
1. signed by an allowed key - stops forged, modified and unsigned knocks;
2. time within the last 30 seconds - stops a recording sent again later;
3. a nonce never seen before - stops a recording sent again inside those 30 seconds;
4. the address inside equals the packet's real source - stops a recording sent from another machine.
So a captured knock can only ever open SSH for the machine that signed it. On success that one
address may reach port 22 for 30 seconds; the normal SSH login still applies.

**10. Role B in four files (B, 2 min).**
Message: how the defence is built - four parts, and two firewall decisions.
firewall.py and guard.nft (B1): one nft table, `inet guard`, rebuilt at every start; three sets,
blocked and knocked (each address with its own expiry, which the kernel enforces even if our program
has stopped) and hidden_ports; five rules whose order is the design - blocked addresses dropped first
so even open connections stop, established connections accepted so an administrator's session
outlives the 30-second permission. Only this file ever runs nft. knock_client.py and knock_checker.py
(B2): the signed knock and its four checks. db.py and dashboard/ (B3): SQLite, and an admin-only page
that never touches the firewall. modes.py and responder.py (B4): a mode switch travels as a request
row; one block per incident, ten minutes, never a decoy.
On the right, the two decisions to defend: a TCP reset, not a drop, because that is exactly what the
kernel sends for an unused port and a drop would show as "filtered"; and fail-closed - if our program
stops the rules stay and SSH stays hidden, and slide 12 says what that costs.
**Then live: round 2.**

**11. Fight back, and why it is safe (B, 2 min).**
Message: an automatic weapon needs its safety catches described before its trigger.
Block only on a confirmed incident; only the real attacker named by unmasking, never a decoy, never a
spoofed address, never the administrator or the allowlist; never an "unknown" attacker; every block
expires by itself after 10 minutes and the kernel ends it; the dashboard lists active blocks with an
Unblock button. One successful automatic block per incident: after T15 showed ordinary web traffic
re-blocking an address by merely updating an old incident, we decided a false re-block costs more
than a missed one. Since 21 December an incident ends once its attacker has been quiet for five
minutes (alerts.forget_seconds), so an attacker who goes away and comes back is blocked again without
a restart; one who scans straight through still gets one block. Unmasking is what makes this safe at
all: without it an attacker could feed us the router's address as a decoy and have us block it.
**Then live: round 3.**

**12. What it cannot prove, and what it costs (A, 2 min).**
Message: we state the limits and the prices before anyone asks.
Left, what detection cannot prove:
- R3 can flag a real user: software that probes several ports by design, like a mail client setting
  itself up, looks exactly like a scanner. That is why the allowlist exists and every block expires.
- No false-alarm rate: T1 and T2 touch one port each, so our claim is "no false alarm in two simple
  cases", not a rate.
- Local network only: routers replace the network card, so unmasking stops at the first router.
Right, what our choices cost:
- Fail-closed means a lockout: if main.py stops while hiding, nothing reads knocks, so even a valid
  knock opens nothing. Recovery is the VM's own console; we hit this for real on 21 December.
- One CPU under a flood: during T7's 12,000 packets in 9.5 seconds the detector fell about 11 seconds
  behind, so later updates were up to 8.16 seconds late. First alerts were not.
- A fast scan finishes in about 1.5 seconds, faster than any block. Blocking stops what comes next,
  and against the slow scan it stops the attacker at probe 8.
If asked about nmap -T0, about five minutes between probes: alerts.forget_seconds must stay above the
slowest probe interval we want to catch, and at 30 seconds -T0 is out of reach. We measured the cliff
on our own recordings: at 15 seconds or less T6 is missed completely, because its probes are 15 seconds
apart; from 20 up every recording gives the same result as before. 30 is twice the margin.

**13. Measured results (A, 2 min).** The table from docs/results.md, section 1 and 2.
Message: every test gave its expected result, twice, and we can repeat it.
- Every scan detected, from the recordings and again live; no alert in either normal-traffic test.
- In every scan R3 fired before R1, after 4 to 8 ports, where R1 needs 15.
- Live, every first alert reached the screen 0.006 to 0.18 seconds after the packet that caused it,
  and not one of the 11 live runs lost a single packet.
- 431 automated tests pass; 18 of 18 practical checks passed; T19 to T21 passed.
- Replaying a recording gives identical incidents every time, with identical ids: show it, round 4.

**14. Conclusion (both, 0.5 min).**
Message: three layers, each measured, each with its price stated.
Detect, reduce the attack surface, respond. Then questions; leave this slide on screen while
answering, because the port strip is the picture people remember.

## The live demo

Three rounds of the same attacker, each round harder for him. They are not one block at the end:
round 1 follows slide 7, round 2 follows slide 10, round 3 follows slide 11, and round 4 is the replay
command during slide 13 (see "How the talk runs"). Mohamed Osman shares the screen and narrates;
Mohammed Egbaria takes remote control and attacks from Kali.

**The one rule that makes or breaks the demo: start a fresh `main.py` for every part.** While a
machine keeps probing, everything about it is kept - each port's first answer, each R3 decision and
its incident - and a confirmed incident gets only one automatic block. A second scan straight after
the first gives R3 nothing new and gets no second block. Since 21 December a machine that has been
quiet for 30 seconds (alerts.forget_seconds) is forgotten and starts afresh, so an ordinary pause
between parts clears it. The dashboard's Reset button does the same at once, without stopping the
detector. Either way, say out loud why we are doing it.

### Before the demo

Order matters: the clock and the key checks must pass before anyone is watching.

1. **Clocks.** Knocks are refused if the administrator's clock is more than 2 seconds ahead or 30
   seconds behind Ubuntu's. Check both machines show the same minute; VirtualBox Guest Additions
   keeps them in step.
2. **Timezone.** Ubuntu is in the administrator's timezone (moved to Asia/Jerusalem on 2026-12-21),
   so the "blocked until" text and the dashboard's clocks agree.
3. **NAT adapters unplugged on both VMs**, so nothing leaves the laptop. Required for the decoy
   round: replies to the ten invented addresses must stay inside the laptop.
4. **Kali's lab adapter in promiscuous mode "Allow All"**, or Kali cannot record the administrator's
   knock for the replay demo.
5. **Keys in place.** `admin_keys/mohamed.pub` on Ubuntu, `keys/mohamed.key` on the Windows host.
   Public key only on the protected machine; the private key never leaves Windows.
   Note: the checker reads the public keys at the first knock, so a key added later needs a restart.
6. **Database folder owned by the normal user**, or the dashboard cannot write a mode switch:
   `sudo chown -R $USER:$USER data`
7. **The VirtualBox console window for Ubuntu stays open**, and in the Hide and Fight back rounds
   `main.py` runs *in that console*, not over SSH. If it stops while hidden, SSH is gone and the
   console is the only way back: `sudo nft delete table inet guard`.
8. **Zoom remote control enabled**, and Kali's window shared with Mohammed.
9. **Snapshot both VMs** (`clean-lab` exists) so a wrong firewall rule costs nothing.
10. **Rehearse once end to end** on the day, and have the backup video ready.

Two windows stay up the whole time:

```bash
sudo .venv/bin/python -u main.py
```

```bash
.venv/bin/uvicorn dashboard.app:app --host 192.168.56.10 --port 8000
```

The dashboard runs as the normal user, never as root, and only 192.168.56.1 may open it:
`http://192.168.56.10:8000` in the browser on the Windows host.

### Round 1, Watch: everything is seen, nothing is touched (about 5 min)

Mode: Watch. Point out that the attacker's scans all succeed in this round - we are only watching.

1. **Normal traffic raises nothing.** From Windows, reload `http://192.168.56.10:8080` a few times
   and log in once with SSH. The dashboard stays empty. Say: 50 web visits and a full SSH login in
   our tests, no alert, and the operator's own SSH session is inside every single recording.
2. **Fast SYN scan.** From Kali:
   `sudo nmap -sS -p 1-1000 192.168.56.10`
   One incident appears almost at once. Say what fired and when: R3 after 4 to 5 probes, in about
   3 to 5 milliseconds of packet time; R1 at probe 15; the whole scan is 1000 probes in about 1.4
   seconds. Show the explanation naming the rule and its evidence. Point out the label starts as
   UNKNOWN and becomes SYN once an open port is reached - on a closed port a half-open scan and a
   full-connection scan are identical, and we say so rather than guess.
3. **Stealth scan.** Restart `main.py`, then from Kali:
   `sudo nmap -sX -p 1-1000 192.168.56.10`
   R2 fires on probe 1, at zero seconds, labeled XMAS. Say why one packet is enough: no normal
   program ever sends FIN+PSH+URG together.
4. **Slow scan - the one that matters.** Restart `main.py`, then from Kali:
   `sudo nmap -sS -T1 -p 20-40,8080 192.168.56.10`
   This takes 105 seconds to fire, and that wait is the point. Fill it with slide 5's argument: R1's
   10-second window never sees more than one port, so counting can never catch this; watch R3's score
   climb by 4 for every closed port. It fires at probe 8. Afterwards: R1 would need a 211-second
   window, and then it would still only fire at probe 16, 225 seconds in.
5. **Decoy scan.** Restart `main.py`, then from Kali:
   `sudo nmap -sS -D RND:10 -p 1-1000 192.168.56.10`
   Eleven claimed addresses, 11,000 probes. One incident, the real attacker named, the ten decoys
   listed and not blamed. Say that this is what makes Round 3 safe. The later updates will lag by a
   few seconds while one CPU catches up - say so before it happens, it is in our results.

### Round 2, Hide: the door disappears (about 3 min)

Switch to Hide **from the dashboard** - that is test T18, the switch applies to the firewall within
about a second. Run `main.py` from the VirtualBox console for this round.

1. **The same scan finds only the website.** From Kali:
   `sudo nmap -sS -p 1-1000 192.168.56.10`
   Port 8080 open, port 22 reported closed exactly like the 998 unused ports. Say why a reset and not
   a drop: a drop reads as "filtered" and advertises that something is being protected.
2. **Any knock-less attempt at port 22 is reported.** Kali tries `ssh 192.168.56.10` and gets
   nothing; the dashboard shows the HIDE signal. Be precise: alone this is low severity and never
   confirmed, because it is most likely an administrator who forgot to knock. It becomes strong only
   together with another rule.
3. **The administrator gets in.** On Windows, from the repository folder:
   `python knock_client.py mohamed 192.168.56.10`
   then `ssh mohamed@192.168.56.10` within 30 seconds. It works. Show the knocked set opening for one
   address only.
4. **The recorded knock is useless.** Kali captured that knock (promiscuous mode) and sends it again:
   `sudo python3 t13_forge.py --iface eth1 --name mohamed --sniff`
   Every variant is rejected with its own reason, printed in main.py's terminal: unsigned, zero
   signature, signed with Kali's own key, the address changed, the time changed, the nonce changed.
   Say the chain: change anything and the signature breaks; change nothing and the nonce or the time
   or the source address catches it.
   If time is short, the signed forgeries from the administrator's own key are
   `python -m tools.t13_admin mohamed 192.168.56.10` on Windows: expired, from the future, and naming
   Kali's address.

### Round 3, Fight back: the attacker is cut off (about 3 min)

Switch to Fight back from the dashboard. Restart `main.py` first, so the earlier incidents cannot
consume their one block.

**The rule for this round: press Unblock before every new scan from Kali.** A block lasts 10 minutes
and the kernel keeps it, so it outlives a restart: `modes.start` reads the saved mode and
`responder.restore` puts every still-active block back for the time it has left. Restart while Kali
is blocked and the next scan is dropped by firewall rule 1 - and it fails in a way that looks like a
broken detector rather than a working firewall. Capture reads frames before the firewall sees them,
so an incident still appears, but Ubuntu never answers, so no port is ever marked closed, R3 never
scores, nothing is confirmed and no block is made. Unblock records the block as ended, so a restart
cannot bring it back, and the fresh run gives Kali a new incident that may be blocked again.

1. **The slow scan is cut off.** From Kali:
   `sudo nmap -sS -T1 -p 20-40,8080 192.168.56.10`
   At probe 8, 105 seconds in, the incident is confirmed and the real attacker is blocked for 10
   minutes. The dashboard shows the block with its time left and an Unblock button. Kali's next
   probes get nothing at all. Say the honest arithmetic: scanning 1000 ports at this rate takes about
   4 hours, and he was stopped after about two minutes and 8 ports.
2. **Press Unblock** and show the block ending at once, recorded as "unblocked by admin". Then say
   that every block would have expired by itself anyway, and that leaving Fight back ends all of them.
   This also clears the way for the next part.
3. **Only the real attacker is blocked.** Restart `main.py`, then from Kali:
   `sudo nmap -sS -D RND:10 -p 1-1000 192.168.56.10`
   One block, on 192.168.56.20. No decoy is blocked. Say that a fast scan like this finishes in about
   1.5 seconds, faster than any block can land - what the block stops is everything the attacker
   planned to do next. Press Unblock again afterwards, for the same reason as in step 2.
4. **The administrator is never blocked.** 192.168.56.1 is in admin_ips. If there is time, show the
   allowlist instead: put `192.168.56.20` in `fight_back.allowlist`, restart, scan, and watch the
   alert appear with no block (test T17). This part scans from Kali too, so step 3's block must be
   gone first.

### Round 4, the numbers, during slide 13 (about 2 min)

On slide 13, in the close, with `docs/results.md` on screen only if asked. End on repeatability:

```bash
python main.py --replay recordings/t6_slow.pcap
```

No root, same incidents, same ids, every time. Say that every rule was built against these recordings
before anything ran live, which is why a 6-minute slow scan never had to be re-run to try a change.

## If something fails live

| What fails | What we do |
|---|---|
| A scan raises nothing | Almost always a stale `main.py` from the previous part. Restart it and run the scan again; say out loud why, it is a design choice we documented. |
| In Fight back, a scan raises an incident but no block, and nmap reports every port filtered | Kali is still blocked from the previous part, so we never answer and R3 never scores. Press Unblock, restart `main.py`, scan again. Turn it into a point: the block is in the kernel, which is why it survives our program stopping. |
| The knock is refused | Read the reason in main.py's terminal, it names the failing check. Usually the clocks drifted, or a key was added after the program started. Check the clocks, restart main.py. |
| SSH is gone in Hide or Fight back | Expected if main.py stopped. Use the VirtualBox console: `sudo nft delete table inet guard`, then start main.py again. Say that this is fail-closed working as designed. |
| The dashboard cannot switch modes | `data/` is owned by root. `sudo chown -R $USER:$USER data`, restart the dashboard. |
| The dashboard will not start, "address already in use" | An old one is frozen (Ctrl+Z, not Ctrl+C). `fg`, then Ctrl+C, then start it again. |
| Updates appear seconds late in a flood | Not a failure. Say the measured number: about 11 seconds behind during T7, caught up within 9 to 14 seconds. |
| Anything else, or we run out of time | Replay the recording for that test instead - no root, identical results - or cut to the backup video. |

## The backup video

One recording of the whole demo, made in the lab beforehand, so a dead VM cannot cost us the
presentation. Record the same four rounds in the same order, with the same narration, and keep it to
about 12 minutes. Shot list:

1. Both terminals and the dashboard side by side; normal traffic, no alert.
2. The fast SYN scan, and the incident appearing with its explanation.
3. The stealth scan and the R2 label.
4. The slow scan in full, all 105 seconds, with R3's score climbing - do not cut this, it is the
   evidence for the research slide.
5. The decoy scan: one incident, the real attacker named, the decoys listed.
6. Hide: the scan that finds only the website, the knock, the SSH login, the rejected replay.
7. Fight back: the slow scan cut off, the block with its countdown, the Unblock.
8. The replay command giving identical output twice.

Keep the file outside the repository and note where it is here once it exists.

## Rehearsal checklist

Run this once on the day, in order. It is the "before the demo" list plus the three rounds, timed.

- [ ] Clocks match; NAT unplugged; Kali promiscuous; keys in place; `data/` owned by the user
- [ ] Snapshot taken; VirtualBox console for Ubuntu open
- [ ] Zoom remote control works and Mohammed can drive Kali
- [ ] Round 1 end to end, timed
- [ ] Round 2 end to end, timed, with main.py in the console
- [ ] Round 3 end to end, timed, with a fresh main.py per part and Unblock before every new scan
- [ ] Round 4, the replay command
- [ ] Total time inside the limit Doron set
- [ ] Backup video recorded and playable from the presenting machine

## Questions we should be ready for

Short answers; the long ones are in docs/report.md.

- **Why not just count ports?** Because the window is the weakness: T6 went slower than the window and
  R1 missed it completely. TRW has no window.
- **Why multiply by 4?** It is the paper's likelihood ratio made simple. Four closed ports more than
  open reaches 256, past the 99 threshold; three reaches 64 and does not. Every number is in
  config.yaml, and docs/results.md section 5 shows what happens when we change them.
- **Would TRW flag a normal user?** Yes - someone who tries 4 different closed ports looks like a
  scanner to it. Our two normal-traffic tests touch one port each, so we cannot report a false-alarm
  rate from them, only "no false alarm in two simple cases".
- **Why trust the MAC address?** We do not trust it as identity; we use it as physical evidence that
  11 claimed addresses came from one card. An attacker can fake it too, and then we cannot say which
  address is his - but his decoys still collapse into one machine, and we say "unknown" and refuse to
  blame anyone rather than guess.
- **Why not block faster?** A 1000-port scan finishes in about 1.4 seconds; nothing reacting to the
  traffic can beat that. The block stops the next step, and against a slow scan it stops the scan
  itself at probe 8.
- **What if your program crashes in Hide mode?** SSH stays hidden and knocks stop being read, so the
  machine needs its console. That is fail-closed, chosen deliberately: we would rather lose remote
  access than silently expose SSH.
- **Why one block per incident?** T15: ordinary web traffic updated an old confirmed incident after
  its block expired and re-blocked the address. A false block on a real user costs more than a missed
  block on an attacker who has already been seen.
- **What did you not test?** A faked MAC, nmap's idle scan, decoys inside the lab network, several
  tests in one long run, and a real false-alarm rate. Hide and Fight back were tested live only, since
  the recordings hold no knocks.

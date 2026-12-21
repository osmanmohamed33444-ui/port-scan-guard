# Presentation and demo

Mohamed Osman and Mohammed Egbaria. Ben-Gurion University, Topics in Network Security (lecturer: Doron Ofek).

What we present, who says what, and exactly how the live demo runs. Every number here comes from
docs/results.md; the commands are the ones the tests actually used (recordings/README.md and
docs/results.md, "Live runs").

**Provisional until Doron confirms the format.** The slide count and the 20 + 10 minute split below are
our own assumption. If he asks for a different length, cut slides 4, 6 and 12 first: they are the
"why it works" slides, and the demo shows the same things.

## Who presents what

The grade is personal, so each of us presents the security topics he built and can defend to any
depth. Both of us have read all the code and can answer about either half.

| | Mohamed Osman (Role A) | Mohammed Egbaria (Role B) |
|---|---|---|
| Slides | 1-7, 12 | 8-11 |
| Security topics | Scan detection, TRW (published research), decoys and spoofing | Signed one-time knocks, Zero Trust "default deny", the firewall, safe automatic blocking |
| In the demo | Shares the screen, drives Ubuntu and the dashboard, explains what the defender sees | Takes remote control in Zoom and runs the attacks from Kali |

Since the Role B handoff (2026-12-20) Mohamed Osman carries Role B's side of the repository, so he
can also answer about firewall.py, modes.py and responder.py if Mohammed is asked something and
wants a second voice. Who *built* each part stays as the table says, and docs/report.md says it too.

## Slide plan

For each slide: the single message, then what we say. Keep one message per slide; the detail lives in
docs/report.md and the numbers in docs/results.md.

**1. Title and the problem (A, 1 min).**
Message: before an attack comes reconnaissance, and reconnaissance is visible.
Say: an attacker who wants in first asks which doors exist. That asking is traffic, and traffic we can
read. Our project detects that asking, hides the door that matters most, and can shut the attacker out.

**2. What we built, in one picture (A, 2 min).**
Message: one Python program, three modes, each including the one before.
Show the pipeline from docs/report.md section 2 (card -> capture -> tracker -> rules -> incident ->
response -> database -> dashboard). Name the three modes and what each adds: Watch detects and
explains, Hide makes SSH invisible without a signed knock, Fight back blocks a confirmed attacker for
10 minutes. Say that detection always runs because it only observes; anything that changes traffic is
switched on deliberately.

**3. The three detection rules (A, 2 min).**
Message: three rules, because one kind of rule cannot catch three kinds of scan.
- R1, counting: 15 or more different ports from one sender in 10 seconds. Ports, not packets, because
  a browser sends many packets to one or two ports.
- R2, strange flags: no flags (NULL), only FIN, or FIN+PSH+URG (Xmas). One packet is enough, because
  inside a normal connection every packet after the first carries ACK.
- R3, TRW: a score, no clock at all. Explained on the next slide.

**4. TRW, and why a counter cannot catch a slow scan (A, 3 min). The research slide.**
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

**5. Naming the real attacker (A, 3 min).**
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

**6. One incident, explained (A, 2 min).**
Message: an alert nobody understands is not a defence.
One incident per attacker for the whole run, repeats merged: T7's 11 addresses and T9's four
repeated scans are one incident each, not 11 and not 4. Every alert says "possible scan", names the
rule and shows the evidence, for example "R1: 15 different ports in 13.9 ms". confirmed means strong
evidence (R3, or R1 together with R2 or HIDE) **and** a named attacker, and only confirmed incidents
can ever be blocked.

**7. Honest limits of detection (A, 1 min).**
Message: we say what we did not prove.
R3 would call a normal user who tries 4 different closed ports a scanner. Our normal-traffic tests
touch one port each, so we report "no false alarm in two simple cases", not a false-alarm rate.
Unmasking works on the local network only, and an attacker who also fakes the MAC can hide which
address is his, though his decoys still collapse into one machine.

**8. Hide: why SSH (B, 2 min).**
Message: the door that gives away the whole machine should not be visible to strangers.
Whoever gets through SSH usually owns the machine, so it draws password guessing and attacks on bugs
in the SSH software itself. Only administrators need it. This is Zero Trust "default deny": every
sender is a stranger until it proves otherwise. The public website stays visible; port 22 answers
exactly like an unused port, so it does not stand out in a scan.

**9. The signed one-time knock (B, 3 min).**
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

**10. The firewall, and failing safely (B, 2 min).**
Message: one file touches the firewall, and it fails closed.
One nft table, `inet guard`, rebuilt at every start, with three sets: blocked and knocked (each
address with its own expiry, which the kernel enforces even if our program has stopped) and
hidden_ports. Rules in order: blocked addresses dropped first, so even open connections stop;
established connections accepted, so an administrator's session outlives the 30-second permission;
the dashboard accepted only from the administrator; port 22 accepted from a knocked address;
anything else to a hidden port gets a TCP reset, which is exactly what the kernel sends for an unused
port. A drop would show as "filtered" and stand out. If our program stops, the rules stay and SSH
stays hidden - we chose fail-closed, and slide 12 says what that costs.

**11. Fight back, and why it is safe (B, 2 min).**
Message: an automatic weapon needs its safety catches described before its trigger.
Block only on a confirmed incident; only the real attacker named by unmasking, never a decoy, never a
spoofed address, never the administrator or the allowlist; never an "unknown" attacker; every block
expires by itself after 10 minutes and the kernel ends it; the dashboard lists active blocks with an
Unblock button. One successful automatic block per incident: after T15 showed ordinary web traffic
re-blocking an address by merely updating an old incident, we decided a false re-block costs more
than a missed one. Unmasking is what makes this safe at all: without it an attacker could feed us the
router's address as a decoy and have us block it.

**12. What it costs, honestly (A, 2 min).**
Message: every choice here has a price, and we know ours.
- Fail-closed means a lockout: if main.py stops in Hide or Fight back, port 22 keeps answering with a
  reset but nothing reads knocks any more, so even a valid knock opens nothing. Recovery is the VM's
  own console. We accepted this deliberately; the alternative gives up fail-closed.
- One block per attacker per run: once a block expires, that attacker is not blocked again until the
  program restarts.
- One CPU under a flood: during T7's 12,000 packets in 9.5 seconds the detector fell about 11 seconds
  behind, so an incident's later updates were up to 8.16 seconds late. First alerts were not: they
  need only the first packets.
- A fast scan finishes in about 1.5 seconds, faster than any block. Blocking stops what comes next,
  not the scan itself. Against the slow scan it stops the attacker at probe 8.

**13. Measured results (A, 2 min).** The table from docs/results.md, section 1 and 2.
Message: every test gave its expected result, twice, and we can repeat it.
- Every scan detected, from the recordings and again live; no alert in either normal-traffic test.
- In every scan R3 fired before R1, after 4 to 8 ports, where R1 needs 15.
- Live, every first alert reached the screen 0.006 to 0.18 seconds after the packet that caused it,
  and not one of the 11 live runs lost a single packet.
- 418 automated tests pass; 18 of 18 practical checks passed; T19 to T21 passed.
- Replaying a recording gives identical incidents every time, with identical ids.

**14. Conclusion (both, 1 min).**
Message: three layers, each measured, each with its price stated.
Detect, reduce the attack surface, respond. Then the demo.

## The live demo

Three rounds of the same attacker, each round harder for him. Mohamed Osman shares the screen and
narrates; Mohammed Egbaria takes remote control and attacks from Kali.

**The one rule that makes or breaks the demo: start a fresh `main.py` for every part.** Nothing
resets during a run - each port's first answer, each R3 decision and each incident last the whole run
- and a confirmed incident gets only one automatic block. A second scan inside the same run gives R3
nothing new and gets no second block. This is a documented design choice (docs/progress.md, A4), not
a bug, and it is worth saying out loud when we restart.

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

### Round 1, Watch: everything is seen, nothing is touched (about 4 min)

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
   This takes 105 seconds to fire, and that wait is the point. Fill it with slide 4's argument: R1's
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

### Round 4, the numbers (about 2 min)

Slide 13 and, if asked, `docs/results.md` on screen. End on repeatability:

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

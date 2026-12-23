# Results (A8): detection on the recordings, and live

What Role A's detector found in tests T1 to T9 of the work plan (docs/work-plan.md), for the report and the presentation.

- The part between the two comment lines below is written by `python -m tools.measure` (from the repo root, no root needed, about 3 minutes). Rerun it after any change to the detection code instead of editing it by hand.
- "replay" rows come from the recordings in recordings/ (made on 2026-11-26; recordings/README.md says what each one holds). "live" rows come from the same tests run live on 2026-11-30 and recorded into recordings/live/ (see "Live runs").
- Everything outside those two lines is written by hand: the live notes and the limits.

<!-- written by python -m tools.measure: don't edit by hand, rerun it -->

## Settings

Watch mode, no knocks, config.yaml as it is: r1.min_ports 15, r1.window_seconds 10, trw.factor 4, trw.scanner_threshold 99, trw.normal_threshold 0.01, alerts.update_seconds 10.

## How each number is measured

- **Probe**: an attempt (SYN, NULL, FIN or Xmas to the protected machine), repeats included, counted
  over every address behind the attacker's network card (in T7 all 11 addresses).
- **The scan's first probe**: the incident's first_seen, the card's first attempt.
- **Seconds**: the packet time of the record after which the incident was published, minus first_seen.
  This is packet time, not the time the alert appeared on screen: live, main.py prints that delay with
  each incident (see "Live runs").
- **When a rule fired**: the first publish of the incident that lists it. A change in the rules is
  published at once, so that is the exact record.
- **First alert**: the incident's first publish. **Confirmed**: its first publish with confirmed=True,
  the earliest moment Fight back may block.
- **Innocent blamed**: any publish, not only the last, that names an address other than the real
  attacker's (192.168.56.20). Decoys are checked against the addresses the attacker's card claimed, counted
  straight from the packets.
- **False alarm**: any incident in T1 or T2, and in the scan tests any incident for another card (every
  file also holds the operator's own SSH session).
- **replay** rows come from the recordings in recordings/, **live** rows from recordings/live/:
  "not run yet" until that file exists.

## 1. Detected or missed, per rule

"probe N, X": the rule first fired once the attacker's card had sent N probes, X after its first probe. "–": it never fired. For T1 and T2, in brackets, how close normal traffic came: R1's highest count of different ports in one window, and R3's highest score.

| Test | Run | Expected | R1 fast | R2 stealth | R3 TRW | Incidents (publishes) | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| T1 web | replay | No scan alert | – (at most 1 port in 10 s) | – | – (score 0.25) | 0 | as expected |
|  | live |  | – (at most 1 port in 10 s) | – | – (score 0.25) | 0 | as expected |
| T2 SSH | replay | No scan alert | – (at most 1 port in 10 s) | – | – (score 0.25) | 0 | as expected |
|  | live |  | – (at most 1 port in 10 s) | – | – (score 0.25) | 0 | as expected |
| T3 SYN | replay | R1 + R3 alert, labeled SYN scan | probe 15, 13.9 ms | – | probe 5, 2.99 ms | 1 (4) | as expected |
|  | live |  | probe 15, 20.1 ms | – | probe 4, 4.9 ms | 1 (4) | as expected |
| T4 connect | replay | R1 + R3 alert, labeled full-connection scan | probe 15, 16.7 ms | – | probe 4, 3.03 ms | 1 (4) | as expected |
|  | live |  | probe 15, 8.11 ms | – | probe 4, 0.908 ms | 1 (4) | as expected |
| T5 NULL | replay | R2 alert, labeled NULL | probe 15, 18 ms | probe 1, 0 ms | probe 5, 3.74 ms | 1 (4) | as expected (R1 and R3 also fired) |
|  | live |  | probe 15, 25.7 ms | probe 1, 0 ms | probe 4, 2.82 ms | 1 (4) | as expected (R1 and R3 also fired) |
| T5 FIN | replay | R2 alert, labeled FIN | probe 15, 14.1 ms | probe 1, 0 ms | probe 6, 3.47 ms | 1 (4) | as expected (R1 and R3 also fired) |
|  | live |  | probe 15, 24.2 ms | probe 1, 0 ms | probe 6, 5.14 ms | 1 (4) | as expected (R1 and R3 also fired) |
| T5 Xmas | replay | R2 alert, labeled Xmas | probe 15, 40.1 ms | probe 1, 0 ms | probe 5, 14.1 ms | 1 (4) | as expected (R1 and R3 also fired) |
|  | live |  | probe 15, 20.8 ms | probe 1, 0 ms | probe 4, 4.52 ms | 1 (4) | as expected (R1 and R3 also fired) |
| T6 slow | replay | R1 misses it, R3 catches it | – | – | probe 8, 105 s | 1 (17) | as expected |
|  | live |  | – | – | probe 8, 105 s | 1 (17) | as expected |
| T7 decoy | replay | One incident naming the real attacker; decoys listed, not blamed | probe 155 (15 ports), 173 ms (for 11 addresses) | – | probe 35 (4 ports), 38.8 ms | 1 (4) | as expected |
|  | live |  | probe 155 (15 ports), 145 ms (for 11 addresses) | – | probe 36 (4 ports), 40.6 ms | 1 (4) | as expected |
| T8 spoofed | replay | Flagged as spoofed; that machine is not blamed | probe 15, 62.1 ms | – | probe 4, 10.7 ms | 1 (3) | as expected |
|  | live |  | probe 15, 61.4 ms | – | probe 4, 13.5 ms | 1 (3) | as expected |
| T9 repeated | replay | One merged incident, not dozens of alerts | probe 15, 15.4 ms | – | probe 4, 2.16 ms | 1 (5) | as expected |
|  | live |  | probe 15, 18.2 ms | – | probe 6, 6.18 ms | 1 (8) | as expected |

## 2. Detection speed

First alert: the incident's first publish, with its rules and severity then. Confirmed: its first publish with confirmed=True. Whole scan: every probe of the attacker's card, from the first to the last.

| Test | Run | First alert | Confirmed | Whole scan |
| --- | --- | --- | --- | --- |
| T3 SYN | replay | probe 5, 2.99 ms: R3 (high) | the same | 1000 probes in 1.4 s |
|  | live | probe 4, 4.9 ms: R3 (high) | the same | 1000 probes in 1.56 s |
| T4 connect | replay | probe 4, 3.03 ms: R3 (high) | the same | 1000 probes in 1.23 s |
|  | live | probe 4, 0.908 ms: R3 (high) | the same | 1000 probes in 512 ms |
| T5 NULL | replay | probe 1, 0 ms: R2 (medium) | probe 5, 3.74 ms: R2 + R3 | 1001 probes (1000 ports) in 2.36 s |
|  | live | probe 1, 0 ms: R2 (medium) | probe 4, 2.82 ms: R2 + R3 | 1001 probes (1000 ports) in 2.44 s |
| T5 FIN | replay | probe 1, 0 ms: R2 (medium) | probe 6, 3.47 ms: R2 + R3 | 1001 probes (1000 ports) in 2.34 s |
|  | live | probe 1, 0 ms: R2 (medium) | probe 6, 5.14 ms: R2 + R3 | 1001 probes (1000 ports) in 2.41 s |
| T5 Xmas | replay | probe 1, 0 ms: R2 (medium) | probe 5, 14.1 ms: R2 + R3 | 1001 probes (1000 ports) in 2.27 s |
|  | live | probe 1, 0 ms: R2 (medium) | probe 4, 4.52 ms: R2 + R3 | 1001 probes (1000 ports) in 2.47 s |
| T6 slow | replay | probe 8, 105 s: R3 (high) | the same | 24 probes (22 ports) in 345 s |
|  | live | probe 8, 105 s: R3 (high) | the same | 24 probes (22 ports) in 345 s |
| T7 decoy | replay | probe 35 (4 ports), 38.8 ms: R3 (high) | the same | 11000 probes (1000 ports) in 8.83 s |
|  | live | probe 36 (4 ports), 40.6 ms: R3 (high) | the same | 11000 probes (1000 ports) in 9.47 s |
| T8 spoofed | replay | probe 4, 10.7 ms: R3 (high) | the same | 30 probes in 125 ms |
|  | live | probe 4, 13.5 ms: R3 (high) | the same | 30 probes in 128 ms |
| T9 repeated | replay | probe 4, 2.16 ms: R3 (high) | the same | 4000 probes (1000 ports) in 14.4 s |
|  | live | probe 6, 6.18 ms: R3 (high) | the same | 16000 probes (1000 ports) in 69.9 s |

## 3. Scan type and unmasking

Scan type: the label at the first alert, and each later label from the probe it appeared. Attacker named: every address the incident named, in order. Decoys: how many of the other addresses the attacker's card claimed are in decoy_ips. Innocent blamed: any address named by any publish other than the real attacker's.

| Test | Run | Expected type | Scan type | Attacker named | Decoys | Spoofed | Innocent blamed |
| --- | --- | --- | --- | --- | --- | --- | --- |
| T3 SYN | replay | SYN | UNKNOWN at the first alert, then SYN from probe 10 (9.99 ms) | 192.168.56.20 in all 4 publishes | none claimed | no | none |
|  | live |  | UNKNOWN at the first alert, then SYN from probe 15 (20.1 ms) | 192.168.56.20 in all 4 publishes | none claimed | no | none |
| T4 connect | replay | CONNECT | UNKNOWN at the first alert, then CONNECT from probe 28 (35.4 ms) | 192.168.56.20 in all 4 publishes | none claimed | no | none |
|  | live |  | UNKNOWN at the first alert, then CONNECT from probe 28 (17.1 ms) | 192.168.56.20 in all 4 publishes | none claimed | no | none |
| T5 NULL | replay | NULL | NULL in every publish | 192.168.56.20 in all 4 publishes | none claimed | no | none |
|  | live |  | NULL in every publish | 192.168.56.20 in all 4 publishes | none claimed | no | none |
| T5 FIN | replay | FIN | FIN in every publish | 192.168.56.20 in all 4 publishes | none claimed | no | none |
|  | live |  | FIN in every publish | 192.168.56.20 in all 4 publishes | none claimed | no | none |
| T5 Xmas | replay | XMAS | XMAS in every publish | 192.168.56.20 in all 4 publishes | none claimed | no | none |
|  | live |  | XMAS in every publish | 192.168.56.20 in all 4 publishes | none claimed | no | none |
| T6 slow | replay | SYN | SYN in every publish | 192.168.56.20 in all 17 publishes | none claimed | no | none |
|  | live |  | SYN in every publish | 192.168.56.20 in all 17 publishes | none claimed | no | none |
| T7 decoy | replay | SYN | UNKNOWN at the first alert, then SYN from probe 135 (159 ms) | 192.168.56.20 in all 4 publishes | 10 of 10 listed | no | none |
|  | live |  | UNKNOWN at the first alert, then SYN from probe 191 (177 ms) | 192.168.56.20 in all 4 publishes | 10 of 10 listed | no | none |
| T8 spoofed | replay | UNKNOWN | UNKNOWN in every publish | 192.168.56.20 in all 3 publishes | 1 of 1 listed (192.168.56.1) | yes | none |
|  | live |  | UNKNOWN in every publish | 192.168.56.20 in all 3 publishes | 1 of 1 listed (192.168.56.1) | yes | none |
| T9 repeated | replay | SYN | UNKNOWN at the first alert, then SYN from probe 18 (18.2 ms) | 192.168.56.20 in all 5 publishes | none claimed | no | none |
|  | live |  | SYN in every publish | 192.168.56.20 in all 8 publishes | none claimed | no | none |

## 4. T6: simple counter (R1) vs TRW (R3)

The same slow scan through both rules. R1's count and R3's score are read from the rules' own state after each record.

|  | R1, simple counter | R3, TRW |
| --- | --- | --- |
| What it counts | different ports in the last 10 s | a score: ×4 for each closed port, ÷4 for each open one (first tries only) |
| Fires at | 15 ports | score 99 |
| replay: highest value | 1 port | 256 |
| replay: result | missed | fired at probe 8, 105 s |
| live: highest value | 1 port | 256 |
| live: result | missed | fired at probe 8, 105 s |
| With a longer window (replay) | from window_seconds 211 on: fired at probe 16 (15 ports), 225 s | – |

### T6 replay, probe by probe

| Probe | Seconds | Port | Our answer | R1: ports in the last 10 s | R3 score |
| --- | --- | --- | --- | --- | --- |
| 1 | 0.0 | 21 | closed | 1 | 4 |
| 2 | 15.0 | 25 | closed | 1 | 16 |
| 3 | 30.0 | 23 | closed | 1 | 64 |
| 4 | 45.0 | 8080 | open | 1 | 16 |
| 5 | 60.1 | 22 | open | 1 | 4 |
| 6 | 75.1 | 40 | closed | 1 | 16 |
| 7 | 90.1 | 33 | closed | 1 | 64 |
| 8 | 105.1 | 28 | closed | 1 | 256: scanner, final |
| 9 | 120.1 | 31 | closed | 1 | decided |
| 10 | 135.1 | 37 | closed | 1 | decided |
| 11 | 150.1 | 21 | repeat | 1 | decided |
| 12 | 165.1 | 32 | closed | 1 | decided |
| 13 | 180.2 | 38 | closed | 1 | decided |
| 14 | 195.2 | 30 | closed | 1 | decided |
| 15 | 210.2 | 29 | closed | 1 | decided |
| 16 | 225.2 | 26 | closed | 1 | decided |
| 17 | 240.2 | 20 | closed | 1 | decided |
| 18 | 255.2 | 36 | closed | 1 | decided |
| 19 | 270.2 | 24 | closed | 1 | decided |
| 20 | 285.2 | 35 | closed | 1 | decided |
| 21 | 300.3 | 34 | closed | 1 | decided |
| 22 | 315.3 | 21 | repeat | 1 | decided |
| 23 | 330.3 | 27 | closed | 1 | decided |
| 24 | 345.3 | 39 | closed | 1 | decided |

### T6 live, probe by probe

| Probe | Seconds | Port | Our answer | R1: ports in the last 10 s | R3 score |
| --- | --- | --- | --- | --- | --- |
| 1 | 0.0 | 21 | closed | 1 | 4 |
| 2 | 15.0 | 8080 | open | 1 | 1 |
| 3 | 30.0 | 23 | closed | 1 | 4 |
| 4 | 45.0 | 22 | open | 1 | 1 |
| 5 | 60.1 | 25 | closed | 1 | 4 |
| 6 | 75.1 | 20 | closed | 1 | 16 |
| 7 | 90.1 | 31 | closed | 1 | 64 |
| 8 | 105.1 | 24 | closed | 1 | 256: scanner, final |
| 9 | 120.1 | 36 | closed | 1 | decided |
| 10 | 135.1 | 40 | closed | 1 | decided |
| 11 | 150.1 | 21 | repeat | 1 | decided |
| 12 | 165.1 | 26 | closed | 1 | decided |
| 13 | 180.1 | 29 | closed | 1 | decided |
| 14 | 195.2 | 33 | closed | 1 | decided |
| 15 | 210.2 | 27 | closed | 1 | decided |
| 16 | 225.2 | 32 | closed | 1 | decided |
| 17 | 240.2 | 28 | closed | 1 | decided |
| 18 | 255.2 | 34 | closed | 1 | decided |
| 19 | 270.2 | 30 | closed | 1 | decided |
| 20 | 285.2 | 35 | closed | 1 | decided |
| 21 | 300.3 | 39 | closed | 1 | decided |
| 22 | 315.3 | 21 | repeat | 1 | decided |
| 23 | 330.3 | 37 | closed | 1 | decided |
| 24 | 345.3 | 38 | closed | 1 | decided |

## 5. Changing the R1 limits

One value at a time, in a deep copy of the config in memory (config.yaml is only read), with every recording through the whole chain. A cell is the probe after which R1 first fired, and the time since the first probe; "missed": R1 never fired. The last column lists the tests whose first alert or confirmation came at another probe than now (probe now → with this value).

### min_ports, with window_seconds 10 as now

| min_ports | T3 SYN | T4 connect | T5 NULL | T5 FIN | T5 Xmas | T6 slow | T7 decoy | T8 spoofed | T9 repeated | False alarms (T1, T2) | First alert or confirmed moved |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 1, 0 ms | 1, 0 ms | 1, 0 ms | 1, 0 ms | 1, 0 ms | 1, 0 ms | 1, 0 ms | 1, 0 ms | 1, 0 ms | T1 web: 1 incident, T2 SSH: 1 incident | first alert: T3 SYN 5→1, T4 connect 4→1, T6 slow 8→1, T7 decoy 35→1, T8 spoofed 4→1, T9 repeated 4→1; confirmed: T5 NULL 5→1, T5 FIN 6→1, T5 Xmas 5→1 |
| 2 | 2, 0.001 ms | 2, 0.001 ms | 2, 0.001 ms | 2, 0.001 ms | 2, 0.001 ms | missed | 12, 16.8 ms | 2, 3.27 ms | 2, 0.001 ms | none | first alert: T3 SYN 5→2, T4 connect 4→2, T7 decoy 35→12, T8 spoofed 4→2, T9 repeated 4→2; confirmed: T5 NULL 5→2, T5 FIN 6→2, T5 Xmas 5→2 |
| 5 | 5, 2.96 ms | 5, 4.31 ms | 5, 3.72 ms | 5, 3.45 ms | 5, 14.1 ms | missed | 45, 46.2 ms | 5, 14.5 ms | 5, 4.08 ms | none | confirmed: T5 FIN 6→5 |
| 10 | 10, 7.26 ms | 10, 10.9 ms | 10, 7.73 ms | 10, 8.53 ms | 10, 28.6 ms | missed | 100, 120 ms | 10, 36.5 ms | 10, 8.05 ms | none | no |
| 15 (now) | 15, 13.9 ms | 15, 16.7 ms | 15, 18 ms | 15, 14.1 ms | 15, 40.1 ms | missed | 155, 173 ms | 15, 62.1 ms | 15, 15.4 ms | none | no |
| 30 | 30, 28.2 ms | 30, 37.9 ms | 30, 45.9 ms | 30, 36.1 ms | 30, 63.2 ms | missed | 320, 300 ms | 30, 125 ms | 30, 31.1 ms | none | no |
| 31 | 31, 31.2 ms | 31, 37.9 ms | 31, 45.9 ms | 31, 44 ms | 31, 63.2 ms | missed | 331, 308 ms | missed | 31, 32.4 ms | none | no |
| 100 | 100, 106 ms | 100, 116 ms | 101, 1.18 s | 101, 1.17 s | 101, 1.16 s | missed | 1090, 871 ms | missed | 100, 109 ms | none | no |
| 1000 | 1000, 1.4 s | 1000, 1.23 s | 1001, 2.36 s | 1001, 2.34 s | 1001, 2.27 s | missed | 10990, 8.82 s | missed | 1000, 1.3 s | none | no |

### window_seconds, with min_ports 15 as now

| window_seconds | T3 SYN | T4 connect | T5 NULL | T5 FIN | T5 Xmas | T6 slow | T7 decoy | T8 spoofed | T9 repeated | False alarms (T1, T2) | First alert or confirmed moved |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0.01 | missed | 285, 338 ms | 332, 1.47 s | missed | missed | missed | missed | missed | missed | none | no |
| 0.05 | 15, 13.9 ms | 15, 16.7 ms | 15, 18 ms | 15, 14.1 ms | 15, 40.1 ms | missed | missed | missed | 15, 15.4 ms | none | no |
| 0.1 | 15, 13.9 ms | 15, 16.7 ms | 15, 18 ms | 15, 14.1 ms | 15, 40.1 ms | missed | missed | 15, 62.1 ms | 15, 15.4 ms | none | no |
| 0.2 | 15, 13.9 ms | 15, 16.7 ms | 15, 18 ms | 15, 14.1 ms | 15, 40.1 ms | missed | 155, 173 ms | 15, 62.1 ms | 15, 15.4 ms | none | no |
| 1 | 15, 13.9 ms | 15, 16.7 ms | 15, 18 ms | 15, 14.1 ms | 15, 40.1 ms | missed | 155, 173 ms | 15, 62.1 ms | 15, 15.4 ms | none | no |
| 10 (now) | 15, 13.9 ms | 15, 16.7 ms | 15, 18 ms | 15, 14.1 ms | 15, 40.1 ms | missed | 155, 173 ms | 15, 62.1 ms | 15, 15.4 ms | none | no |
| 60 | 15, 13.9 ms | 15, 16.7 ms | 15, 18 ms | 15, 14.1 ms | 15, 40.1 ms | missed | 155, 173 ms | 15, 62.1 ms | 15, 15.4 ms | none | no |
| 210 | 15, 13.9 ms | 15, 16.7 ms | 15, 18 ms | 15, 14.1 ms | 15, 40.1 ms | missed | 155, 173 ms | 15, 62.1 ms | 15, 15.4 ms | none | no |
| 211 | 15, 13.9 ms | 15, 16.7 ms | 15, 18 ms | 15, 14.1 ms | 15, 40.1 ms | 16, 225 s | 155, 173 ms | 15, 62.1 ms | 15, 15.4 ms | none | no |
| 600 | 15, 13.9 ms | 15, 16.7 ms | 15, 18 ms | 15, 14.1 ms | 15, 40.1 ms | 16, 225 s | 155, 173 ms | 15, 62.1 ms | 15, 15.4 ms | none | no |

<!-- end of what python -m tools.measure writes -->

## Live runs

Each live test is a recorded test run again with Kali while the program runs live. The human runs these commands, because they need sudo:

1. Once: `mkdir -p recordings/live`. Close VS Code's remote connection until all tests are done: it sends traffic on the lab network.
2. Terminal 1 on Ubuntu, the A1 command with the test's file name from recordings/, for example: `sudo tcpdump -i enp0s8 -s 96 -Z $USER -w recordings/live/t3_syn.pcap tcp or arp`
3. Terminal 2: a fresh main.py for every test (until 2026-12-21 nothing reset during a run; see "One automatic block per incident" below), with its output saved next to the recording under the same name: `sudo .venv/bin/python -u main.py 2>&1 | tee -i recordings/live/t3_syn.txt` (`-u` prints each line at once; `tee -i` keeps saving through Ctrl+C, so the "stopped:" line is saved too).
4. Run the test as recordings/README.md describes it, from Kali (from Windows for T2). For T7, unplug the NAT adapters first.
5. Wait until main.py has printed the incident's last update, with its "shown ..." line. After a big scan (T7, T9) that takes up to a minute while it catches up. Then Ctrl+C in terminal 2, then in terminal 1.
6. When all are done: `python -m tools.measure` fills in the live rows above from recordings/live/.

What only a live run shows, from main.py's output (recordings/live/, the .txt file of each test):
- **Kernel drops**: the "dropped" count in the "stopped:" line that main.py prints at Ctrl+C.
- **First alert shown after**: the "shown ... after the packet that triggered it" line under the first incident main.py prints.
- **Confirmed shown after**: the same line under the first incident that says "confirmed" (often the same incident).
- **Same as the live rows**: whether main.py printed the same rules, scan type, attacker and decoys as the live rows above give for its recording. With 0 kernel drops they must be the same.

| Test | Date | Kernel drops | First alert shown after | Confirmed shown after | Same as the live rows | Notes |
|---|---|---|---|---|---|---|
| T1 web | 2026-11-30 | 0 | | | yes | 50 visits, no alert. |
| T2 SSH | 2026-11-30 | 0 | | | yes | One new login from Windows, again ended by Windows' RST; no alert. |
| T3 SYN | 2026-11-30 | 0 | 0.106 s | 0.106 s | yes | R3 at probe 4 (the recording: 5). |
| T4 connect | 2026-11-30 | 0 | 0.0944 s | 0.0944 s | yes | CONNECT from probe 28, as in the recording. Ctrl+C cut off the last update (see below). |
| T5 NULL | 2026-11-30 | 0 | 0.006 s | 0.054 s | yes | R2 alone at probe 1 (medium), confirmed with R3 at probe 4. Ctrl+C cut off the last update. |
| T5 FIN | 2026-11-30 | 0 | 0.0158 s | 0.1 s | yes | Confirmed with R3 at probe 6. |
| T5 Xmas | 2026-11-30 | 0 | 0.00837 s | 0.154 s | yes | Confirmed with R3 at probe 4. |
| T6 slow | 2026-11-30 | 0 | 0.00773 s | 0.00773 s | yes | R1 missed it again; R3 at probe 8, 105 s after the first probe, as in the recording. |
| T7 decoy | 2026-11-30 | 0 | 0.176 s | 0.176 s | yes | 12,000 packets in 9.5 s; the 1000-port update was shown 8.16 s after its packet (limit 1 below). A first try was stopped before main.py had caught up, so the test was run again. |
| T8 spoofed | 2026-11-30 | 0 | 0.0276 s | 0.0276 s | yes | Spoofed; 192.168.56.20 named from Kali's ARP request, Windows not blamed. |
| T9 repeated | 2026-11-30 | 0 | 0.128 s | 0.128 s | yes | The line of 4 scans ran 4 times: 16 nmap runs in four groups, 27, 5 and 5 s apart, still one incident (8 publishes). R1 started a new burst after the 27 s pause, in the same incident. Updates were shown up to 7.6 s after their packet. |

For T1 and T2 the two alert columns stay empty unless there is a false alarm.

**Ctrl+C during an update.** In T4 and T5 NULL, Ctrl+C came while main.py was printing the incident's last update, so that update has no "shown" line and the "stopped:" line follows it on the same line. Pressing Ctrl+C sends a packet over the SSH session, and that packet most likely triggered the held-back update itself. No number above depends on it, but main.py should stop between records before Role B's parts run inside alerts.publish (docs/progress.md, "Still open").

## What our recordings can't show

1. **When an alert appears on screen.** All times above are packet times: the moment the evidence was complete in the traffic. The live runs measured how much later main.py showed it (see "Live runs"): every first alert appeared 0.006 to 0.18 s after its packet. Big floods are slower. While T7's 12,000 packets arrived in 9.5 s, Ubuntu's one CPU was busy receiving them and the detector decoded only about 100 packets a second; once the flood stopped it decoded about 800 a second. It fell about 11 s behind and had caught up 9 to 14 s after the scan ended (worked out from main.py's summary line every 5 seconds). So an incident's later updates came late (T7: 8.16 s, T9: up to 7.6 s), but not its first alert, which needs only the scan's first packets. How long Fight back takes to block is Role B's T15 and T16.
2. **Lost packets.** A recording is complete. Only a live run can lose packets, and main.py's "stopped:" line counts them. None of the 11 live runs lost one: the 64 MB receive buffer (A2) held every backlog, the largest about 9,500 packets, in T7.
3. **Two runs per test.** nmap shuffles the port order, so the probe where R3 decides changes from run to run; in our runs it was after 4 to 6 ports in every scan but T6. From the rule itself (worked out, not measured): R3 says "scanner" once it has seen 4 more closed than open first tries (4^4 = 256 reaches 99, 4^3 = 64 does not). With only port 22 open in ports 1 to 1000, that takes 4 to 6 ports. With 22 and 8080 open, as in T6, it takes 4 to 8. But nmap doesn't shuffle all ports alike: it tries a set of well-known ports first, shuffled only among themselves. In the six 1000-port scans we checked, the first 20 probes were always the same 20 ports (21, 22, 23, 25, 53, 80, 110 and so on), and both T6 runs began with 21, 22, 23, 25 and 8080. So against nmap, T6's two open ports always come before the decision and R3 needs exactly 8 probes: 105 s at one probe every 15 s, in both runs, instead of the work plan's "roughly one minute".
4. **Thin normal traffic.** T1 and T2 touch one port each, so only min_ports 1 makes them raise an alarm, and the false-alarm cost of lower R1 limits or a longer window can't be measured. Neither has a normal user who tries 4 different closed ports, which R3 would call a scanner and confirm. Our result is "no false alarm in two simple cases", not a false-alarm rate.
5. **No scan that only R1 catches.** In every recording and live run R3 fires before R1: after 4 to 8 ports, where R1 needs 15. R1's own case, a scan of mostly open or unanswered ports, is tested only with hand-made records (tests/test_alerts.py).
6. **Unmasking was recorded once for each case.** T7's ten decoys all lie outside 192.168.56.0/24, and T8 is 30 Scapy probes that claim one address. Decoys inside the lab network and forged ARP are tested only with hand-made records (tests/test_unmask.py). A faked MAC and nmap's idle scan were not recorded at all.
7. **Watch mode only.** The recordings hold no knocks (tcpdump's filter was "tcp or arp"), so a Hide-mode replay can only mean "nobody knocked". Hide and Fight back are Role B's live tests, T10 to T18.
8. **One test per file, from a fresh start.** Several tests in one long run aren't measured. When these numbers were taken nothing reset during a run (A4), so each live test started a fresh main.py; since 2026-12-21 a machine is forgotten after alerts.forget_seconds of silence, and since 2026-12-23 the dashboard's Reset does the same at once, but every number above still comes from one test per run. T6 covers 22 ports in 6 minutes, not the 4-hour scan of 1000 ports. R3's decision doesn't depend on the length of the scan, only on its first ports.

## One automatic block per incident

responder.may_block_again allows one successful automatic block per incident, and alerts.py keeps
one incident per attacker card while that card keeps probing. Together: an attacker who scans on
after a block expires is not blocked again, because it is still the same incident.

This is deliberate (Role B's T15 note below): re-blocking was firing on ordinary traffic that merely
updated an old incident, and a false re-block costs more than a missed one.

Until 2026-12-21 an incident never ended during a run, so a blocked attacker could not be blocked
again until main.py restarted. Since then a card that sends nothing for alerts.forget_seconds
(30 s since 2026-12-23; 300 s when it was added) is forgotten, and its next probe starts a new
incident, which may be blocked on its own
evidence. The T15 protection is unchanged: ordinary traffic after a gap starts no incident at all,
because an incident only begins when a rule fires.

The value is measured, not guessed. The longest silence by the attacker's card in any of the eleven
recordings is 15.6 s (t6_slow, the 15-second slow scan); the longest by any card is 37.2 s. On
2026-12-23 every recording was replayed with forget_seconds at 10, 15, 20, 25, 30, 45, 60 and 300 s.
From 20 s up, all eleven give exactly the incidents they give at 300 s: the same rules, scan type,
attacker, confirmed, severity, ports, decoys and spoofed. At 15 s and below, t6_slow gives no incident
at all, and it is the only one that changes: its probes are 15 s apart, so its card is forgotten between every two of them
and R3's score never reaches 99. 30 s is about twice that cliff. Re-running `python -m tools.measure`
at 30 s reproduced every table in the generated section of this file byte for byte, so no number above
moved. Setting forget_seconds to 0 restores the behaviour before 2026-12-21 exactly.

The cost of 30 s: a scan slower than one probe every 30 s, such as nmap -T0 (about one probe every
five minutes), is forgotten between its probes and never caught, as it nearly was at 300 s. Outside a
lab demo this number should be far higher.

Between the parts of a demo, a 30-second pause clears the detector, and the dashboard's Reset button
(2026-12-23) does it at once, so main.py no longer needs restarting.

## Forgetting and Reset, checked live (2026-12-23)

Live, in Watch mode, with `nmap -sS -p 1-200 192.168.56.10` from Kali. Times are packet times from
main.py's output; each incident is named by the first 8 characters of its id.

| What happened | Result |
|---|---|
| Three scans, at 20:36:18, 20:36:24 and 20:36:53: gaps of 6 s and 29 s | One incident, 82fee34d: every gap was under forget_seconds (30 s) |
| Reset pressed on the dashboard at 20:37:02 | "detector reset: 2 machine(s) forgotten": Kali, and the Windows host, whose browser asks the dashboard for its state every 2 seconds |
| A scan at 20:37:09, 7 s after the reset, main.py not restarted | A new incident, 625e5b86, confirmed again from scratch (R3: 4 closed and 0 open ports) |
| A scan at 20:38:46, 97 s after the one before, no Reset | A new incident, 5637b6f3: the gap alone forgot the card |

The first row shows the boundary: the third scan came 29 s after the second, so it joined the same
incident. main.py's summary lines tell the scans apart: the first update reported "R1: 200 different
ports in 5.52 seconds", two scans in one 10-second window, and the third scan fired R1 afresh, "200
different ports in 0.248 seconds".

Earlier that evening a Reset was pressed while main.py was stopped. It was never applied: when main.py
started, it cancelled the waiting request with "not applied: main.py was not running", so a click
never takes effect long after it was made.

## Role B: final validation (2026-12-20)

This hand-written section is separate from the generated Role A measurements.

| Validation | Reported result |
|---|---|
| Automated suite | 418/418 passed |
| Practical checks | 18/18 passed |
| Warnings | One existing warning (httpx deprecation) |
| T20 replay | Identical outputs; database unchanged |

### T15 correction and final policy

Normal web traffic after block expiry updated an existing confirmed incident, causing an unintended automatic reblock under the earlier timestamp-based policy. The final decision was to allow one successful automatic block per incident rather than infer a new scan from an update to an old incident.

A confirmed incident can receive only one successful automatic block. Expiry, manual Unblock, leaving Fight back, or restart do not authorize another automatic block for that same incident. Failed block attempts may be retried; a new confirmed incident is eligible independently.

Limitation: a later scan merged into an already successfully blocked incident does not trigger a second automatic block. This is a deliberate trade-off to avoid false reblocking.

The practical validation was performed in the private VM lab. Kali network settings were restored afterwards. The aggregate pass counts are reported from the final session; individual timing measurements and the full per-check transcript are not reproduced here.



## Joint integration validation (2026-12-20)

| Test | Result | Observation |
|---|---|---|
| T19 - Restart | PASS | Previous incidents remain visible after restart. |
| T20 - Replay | PASS | Repeated replay runs produce identical outputs. |
| T21 - No permission | PASS | Startup without root fails clearly. The dashboard reports detector and firewall errors. |

Final automated test run: 418 passed, 1 warning in 8.37s.

The integration between Role A and Role B was reviewed.
No additional code changes were identified as necessary.

Known limitation: Ctrl+C may interrupt incident processing.
Graceful shutdown is not an explicit work-plan requirement
and was deferred.
"""A8: measures Role A's detector on the recordings and writes docs/results.md.

Usage, from the repo root (no root needed):
    python -m tools.measure                 every test file; rewrites the generated part of docs/results.md
    python -m tools.measure FILE.pcap ...   only these files; prints their results, writes nothing

It runs the real chain, alerts.Detector, built as main.py --replay builds it
(Watch mode, no knocks), except that publish appends to a list. It is never
alerts.publish, which reaches Role B's database and responder after the
connect step, and the records come from replay.read_records, so a knock in a
file would only be logged. config.yaml is only read: the R1 sweep changes deep
copies of it in memory, and nothing is written if the loaded config changed.

Each file is one test of the work plan (TESTS), checked against its expected
result. recordings/ holds the recordings of 2026-11-26; recordings/live/ the
same tests run live (tcpdump next to main.py), under the same file names. Both
are measured by the same code. METHOD, also written into docs/results.md, says
how each number is measured. Two numbers come from the rules' own state, read
after each record: R1's count of ports in its window and R3's score.
"""
import argparse
import copy
from dataclasses import dataclass
from pathlib import Path

from alerts import UNKNOWN, Detector
from capture import TcpRecord, load_config
from models import Incident
from replay import read_records
from rules import seconds_text
from tracker import probe_kind
from unmask import by_address

RESULTS = Path("docs/results.md")
RECORDINGS = Path("recordings")
LIVE = RECORDINGS / "live"
START = "<!-- written by python -m tools.measure: don't edit by hand, rerun it -->"
END = "<!-- end of what python -m tools.measure writes -->"
KALI = ("192.168.56.20", "08:00:27:f6:ba:fa")   # (address, card) of the attacker in every scan test
RULES = ("R1", "R2", "R3")                       # Watch mode: HIDE never fires
SOURCES = ("replay", "live")
# The R1 sweep, one value at a time. 31 and 211 are measured edges: T8 tried
# only 30 ports, and T6 needs a window of more than 210 seconds.
MIN_PORTS = (1, 2, 5, 10, 15, 30, 31, 100, 1000)
WINDOW_SECONDS = (0.01, 0.05, 0.1, 0.2, 1, 10, 60, 210, 211, 600)


@dataclass(frozen=True)
class Test:
    file: str              # the same name in recordings/ and recordings/live/
    name: str              # short, for the tables
    expected: str          # the expected result in the work plan's test plan
    label: str | None      # the expected scan type (recordings/README.md); None: normal traffic, no incident
    fire: tuple = ()       # rules that must fire
    miss: tuple = ()       # rules that must not fire
    spoofed: bool = False

    @property
    def scan(self) -> bool:
        return self.label is not None


TESTS = (
    Test("t1_web.pcap", "T1 web", "No scan alert", None),
    Test("t2_ssh.pcap", "T2 SSH", "No scan alert", None),
    Test("t3_syn.pcap", "T3 SYN", "R1 + R3 alert, labeled SYN scan", "SYN", ("R1", "R3")),
    Test("t4_connect.pcap", "T4 connect", "R1 + R3 alert, labeled full-connection scan", "CONNECT",
         ("R1", "R3")),
    Test("t5_null.pcap", "T5 NULL", "R2 alert, labeled NULL", "NULL", ("R2",)),
    Test("t5_fin.pcap", "T5 FIN", "R2 alert, labeled FIN", "FIN", ("R2",)),
    Test("t5_xmas.pcap", "T5 Xmas", "R2 alert, labeled Xmas", "XMAS", ("R2",)),
    Test("t6_slow.pcap", "T6 slow", "R1 misses it, R3 catches it", "SYN", ("R3",), ("R1",)),
    Test("t7_decoy.pcap", "T7 decoy", "One incident naming the real attacker; decoys listed, not blamed",
         "SYN"),
    Test("t8_spoof.pcap", "T8 spoofed", "Flagged as spoofed; that machine is not blamed", "UNKNOWN",
         spoofed=True),
    Test("t9_repeat.pcap", "T9 repeated", "One merged incident, not dozens of alerts", "SYN"),
)
SLOW = "t6_slow.pcap"       # the slow scan: R1 and TRW side by side, probe by probe

METHOD = f"""## How each number is measured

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
  attacker's ({KALI[0]}). Decoys are checked against the addresses the attacker's card claimed, counted
  straight from the packets.
- **False alarm**: any incident in T1 or T2, and in the scan tests any incident for another card (every
  file also holds the operator's own SSH session).
- **replay** rows come from the recordings in recordings/, **live** rows from recordings/live/:
  "not run yet" until that file exists.
"""


# --- running the chain ---

@dataclass(frozen=True)
class Publish:
    time: float            # packet time of the record after which it was published
    probes: int            # the probes its card had sent by then
    incident: Incident


def read(path: Path, config: dict) -> tuple:
    return tuple(read_records(str(path), config["protected_ip"], config["knock"]["udp_port"]))


def run(records, config: dict, after=None) -> tuple[Detector, list[Publish]]:
    """The chain on the records, as main.py --replay runs it, but publishing to a list.
    after(detector, record), if given, runs after each record and only reads."""
    published = []

    def collect(incident: Incident) -> None:
        probes = sum(n for (_, mac), n in detector.rules.attempts.items() if mac == incident.attacker_mac)
        published.append(Publish(detector.alerts.now, probes, incident))

    detector = Detector(config, lambda: "watch", lambda ip: False, publish=collect)
    for record in records:
        detector.handle(record)
        if after is not None:
            after(detector, record)
    detector.finish()
    return detector, published


def is_attempt(record) -> bool:
    return isinstance(record, TcpRecord) and record.direction == "in" and probe_kind(record.flags) is not None


# --- what one file gives ---

@dataclass(frozen=True)
class Moment:
    """How far the scan had got at one publish of the attacker's incident."""
    probes: int
    ports: int
    seconds: float         # after the scan's first probe
    rules: tuple
    severity: str


@dataclass
class Measured:
    test: Test
    source: str               # "replay" or "live"
    attacker: str | None      # the real attacker's address; None in T1 and T2
    incidents: int            # every incident in the file
    false_alarms: list        # the cards of incidents that are not about the attacker
    ids: int                  # incidents for the attacker's card (one is expected)
    publishes: int            # publishes of the attacker's incident
    fired: dict               # rule -> the Moment it first fired for the attacker's card
    addresses: dict           # rule -> how many of the card's addresses it fired for
    first_alert: Moment | None
    confirmed: Moment | None
    labels: list              # (scan type, the Moment it began), in order
    named: list               # each attacker_ip of the attacker's incident, in order
    blamed: list              # innocent addresses named by any publish
    claimed: list             # the addresses the attacker's card claimed, counted from the packets
    final: Incident | None    # the attacker's incident as last published
    probes: int               # the attacker's card's probes in the whole file
    differs: list             # what differs from the expected result: empty when as expected


def moment(p: Publish) -> Moment:
    i = p.incident
    return Moment(p.probes, i.ports_tried, p.time - i.first_seen, tuple(i.rules), i.severity)


def claimed_addresses(records, mac: str | None) -> list[str]:
    """The addresses a card's attempts claimed, read straight from the packets (no tracker, no unmask)."""
    return sorted({r.src_ip for r in records if is_attempt(r) and r.src_mac == mac}, key=by_address)


def measure_file(test: Test, records, config: dict, source: str = "replay", attacker=KALI) -> Measured:
    """Every number of one file. attacker is the (address, card) that really scanned; in T1
    and T2 nobody scanned, so every incident there is a false alarm."""
    ip, mac = attacker if test.scan else (None, None)
    detector, published = run(records, config)
    mine = [p for p in published if p.incident.attacker_mac == mac]
    moments = [moment(p) for p in mine]
    fired = {}
    for rule in RULES:
        first = next((m for m in moments if rule in m.rules), None)
        if first is not None:
            fired[rule] = first
    labels = []
    for p, m in zip(mine, moments):
        if not labels or labels[-1][0] != p.incident.scan_type:
            labels.append((p.incident.scan_type, m))
    card = detector.alerts.cards.get(mac)
    measured = Measured(
        test, source, ip,
        incidents=len({p.incident.id for p in published}),
        false_alarms=sorted({p.incident.attacker_mac for p in published} - {mac}),
        ids=len({p.incident.id for p in mine}),
        publishes=len(mine),
        fired=fired,
        addresses={rule: len(senders) for rule, senders in card.fired.items()} if card else {},
        first_alert=moments[0] if moments else None,
        confirmed=next((m for p, m in zip(mine, moments) if p.incident.confirmed), None),
        labels=labels,
        named=list(dict.fromkeys(p.incident.attacker_ip for p in mine)),
        blamed=sorted({p.incident.attacker_ip for p in published} - {ip, UNKNOWN}, key=by_address),
        claimed=claimed_addresses(records, mac),
        final=mine[-1].incident if mine else None,
        probes=sum(n for (_, card_mac), n in detector.rules.attempts.items() if card_mac == mac),
        differs=[])
    measured.differs = differences(measured)
    return measured


def differences(m: Measured) -> list[str]:
    """What differs from the test's expected result."""
    t, found = m.test, []
    found += [f"false alarm: an incident for card {card}" for card in m.false_alarms]
    found += [f"BLAMED {address}" for address in m.blamed]
    if not t.scan:
        return found
    if m.final is None:
        return found + ["no incident for the attacker's card"]
    if m.ids != 1:
        found.append(f"{m.ids} incidents for the attacker's card")
    found += [f"{rule} did not fire" for rule in t.fire if rule not in m.fired]
    found += [f"{rule} fired" for rule in t.miss if rule in m.fired]
    if m.final.scan_type != t.label:
        found.append(f"labeled {m.final.scan_type}")
    if m.final.attacker_ip != m.attacker:
        found.append(f"attacker {m.final.attacker_ip}")
    if set(m.final.decoy_ips) != set(m.claimed) - {m.attacker}:
        found.append(f"decoys {', '.join(m.final.decoy_ips) or 'none'}")
    if m.final.spoofed != t.spoofed:
        found.append("flagged as spoofed" if m.final.spoofed else "not flagged as spoofed")
    return found


def margins(records, config: dict) -> tuple[int, float]:
    """Normal traffic, from the rules' own state: R1's highest count of different ports
    in one window, and R3's highest score."""
    highest = 0

    def after(detector, record):
        nonlocal highest
        if is_attempt(record):
            window = detector.rules.r1.senders[(record.src_ip, record.src_mac)].counts
            highest = max(highest, len(window))

    detector, _ = run(records, config, after)
    return highest, max((s.score for s in detector.rules.r3.senders.values()), default=1.0)


@dataclass
class SlowProbe:
    """One probe of the slow scan, with R1's count and R3's score from the rules' own state."""
    n: int
    seconds: float              # after the first probe
    port: int
    repeat: bool                # the port was tried before (R3 counts first tries only)
    r1: int                     # R1's count right after it: different ports in the window
    answer: str | None = None   # our first answer, "open" or "closed"; None for a repeat or no answer yet
    score: float | None = None  # R3's score right after that answer
    decision: str | None = None  # R3's decision by then: "scanner", "normal" or None


def timeline(records, config: dict, attacker=KALI) -> list[SlowProbe]:
    """The slow scan probe by probe."""
    probes = []

    def after(detector, record):
        sender = detector.tracker.senders.get(attacker)
        if sender is None:
            return
        if is_attempt(record) and (record.src_ip, record.src_mac) == attacker:
            probes.append(SlowProbe(len(probes) + 1, record.time - sender.first_seen, record.dport,
                                    sender.ports[record.dport].tries > 1,
                                    len(detector.rules.r1.senders[attacker].counts)))
        for probe in probes:             # our answer comes a few milliseconds after the probe
            result = sender.ports[probe.port].result
            if not probe.repeat and probe.answer is None and result is not None:
                r3 = detector.rules.r3.senders[attacker]
                probe.answer, probe.score, probe.decision = result, r3.score, r3.decision

    run(records, config, after)
    return probes


# --- all files, and the R1 sweep ---

@dataclass
class Setting:
    key: str                # "min_ports" or "window_seconds"
    value: float
    results: dict           # file -> Measured with this value


def sweep(recordings: dict, config: dict, min_ports=MIN_PORTS, window_seconds=WINDOW_SECONDS,
          report=lambda text: None) -> list[Setting]:
    """R1's limits one at a time, each in a deep copy of the config, on the recordings given
    (file -> records). Today's value is always one of the settings."""
    settings = []
    for key, values in (("min_ports", min_ports), ("window_seconds", window_seconds)):
        for value in sorted(set(values) | {config["r1"][key]}):
            report(f"R1 sweep: {key} {value:g}")
            changed = copy.deepcopy(config)
            changed["r1"][key] = value
            results = {t.file: measure_file(t, recordings[t.file], changed) for t in TESTS if t.file in recordings}
            settings.append(Setting(key, value, results))
    return settings


@dataclass
class Report:
    config: dict
    runs: list              # (Test, {source: Measured}) in TESTS order; "live" only when recorded
    margins: dict           # (file, source) -> margins() of normal traffic
    timelines: dict         # source -> timeline() of the slow scan
    sweep: list             # Settings, on the recordings only


def measure_all(config: dict) -> Report:
    files = {"replay": {}, "live": {}}
    for t in TESTS:
        for source, folder in (("replay", RECORDINGS), ("live", LIVE)):
            if source == "replay" or (folder / t.file).exists():
                print(f"reading {folder / t.file}", flush=True)
                files[source][t.file] = read(folder / t.file, config)
    runs, margins_, timelines = [], {}, {}
    for t in TESTS:
        measured = {}
        for source in SOURCES:
            records = files[source].get(t.file)
            if records is None:
                continue
            measured[source] = m = measure_file(t, records, config, source)
            print(f"{t.name} ({source}): {result_text(m)}", flush=True)
            if not t.scan:
                margins_[t.file, source] = margins(records, config)
            if t.file == SLOW:
                timelines[source] = timeline(records, config)
        runs.append((t, measured))
    settings = sweep(files["replay"], config, report=lambda text: print(text, flush=True))
    return Report(config, runs, margins_, timelines, settings)


# --- writing it down ---

def duration(seconds: float) -> str:
    """Under a second in milliseconds ("2.99 ms"), else in seconds ("1.4 s", "105 s")."""
    seconds = round(seconds, 6)            # packet times have microseconds
    if seconds < 1:
        return f"{seconds * 1000:.3g} ms"
    return f"{seconds_text(seconds)} s"


def plural(n: int, word: str) -> str:
    return f"{n} {word}{'s' if n != 1 else ''}"


def at(m: Moment) -> str:
    """"probe 5, 2.99 ms": the probe it came after, and the time since the first probe."""
    ports = f" ({plural(m.ports, 'port')})" if m.ports != m.probes else ""
    return f"probe {m.probes}{ports}, {duration(m.seconds)}"


def row(*cells) -> str:
    return "| " + " | ".join(str(cell) for cell in cells) + " |"


def result_text(m: Measured) -> str:
    if m.differs:
        return "differs: " + "; ".join(m.differs)
    extra = [rule for rule in m.fired if m.test.fire and rule not in m.test.fire]
    return "as expected" + (f" ({' and '.join(extra)} also fired)" if extra else "")


def rule_cell(m: Measured, rule: str) -> str:
    if rule not in m.fired:
        return "–"
    n = m.addresses.get(rule, 1)
    return at(m.fired[rule]) + (f" (for {n} addresses)" if n > 1 else "")


def alert_cell(m: Moment | None) -> str:
    return "–" if m is None else f"{at(m)}: {' + '.join(m.rules)} ({m.severity})"


def confirmed_cell(m: Measured) -> str:
    if m.confirmed is None:
        return "never"
    if m.confirmed == m.first_alert:
        return "the same"
    return f"{at(m.confirmed)}: {' + '.join(m.confirmed.rules)}"


def whole_cell(m: Measured) -> str:
    if m.final is None:
        return "–"
    probes = plural(m.probes, "probe")
    if m.final.ports_tried != m.probes:
        probes += f" ({plural(m.final.ports_tried, 'port')})"
    return f"{probes} in {duration(m.final.last_seen - m.final.first_seen)}"


def type_cell(m: Measured) -> str:
    if not m.labels:
        return "–"
    (first, _), *later = m.labels
    if not later:
        return f"{first} in every publish"
    changes = [f"{label} from probe {when.probes} ({duration(when.seconds)})" for label, when in later]
    return ", then ".join([f"{first} at the first alert"] + changes)


def named_cell(m: Measured) -> str:
    if not m.named:
        return "–"
    if len(m.named) == 1:
        publishes = "its one publish" if m.publishes == 1 else f"all {m.publishes} publishes"
        return f"{m.named[0]} in {publishes}"
    return ", then ".join(m.named)


def decoys_cell(m: Measured) -> str:
    """How many of the other addresses the attacker's card claimed are in decoy_ips."""
    if m.final is None:
        return "–"
    others = [ip for ip in m.claimed if ip != m.attacker]
    extra = [ip for ip in m.final.decoy_ips if ip not in others]
    if not others and not extra:
        return "none claimed"
    listed = [ip for ip in others if ip in m.final.decoy_ips]
    text = f"{len(listed)} of {len(others)} listed" + (f" ({', '.join(others)})" if len(others) <= 2 else "")
    return text + (f", and {', '.join(extra)} too" if extra else "")


def scans(r: Report) -> list:
    return [(t, measured) for t, measured in r.runs if t.scan]


def rules_table(r: Report) -> list[str]:
    window = seconds_text(r.config["r1"]["window_seconds"])
    lines = ["## 1. Detected or missed, per rule", "",
             '"probe N, X": the rule first fired once the attacker\'s card had sent N probes, X after its first '
             'probe. "–": it never fired. For T1 and T2, in brackets, how close normal traffic came: R1\'s '
             "highest count of different ports in one window, and R3's highest score.", "",
             row("Test", "Run", "Expected", "R1 fast", "R2 stealth", "R3 TRW", "Incidents (publishes)", "Result"),
             row(*["---"] * 8)]
    for t, measured in r.runs:
        for source in SOURCES:
            m = measured.get(source)
            head = (t.name, source, t.expected) if source == "replay" else ("", source, "")
            if m is None:
                lines.append(row(*head, "not run yet", "", "", "", ""))
                continue
            cells = [rule_cell(m, rule) for rule in RULES]
            margin = r.margins.get((t.file, source))
            if margin is not None:
                peak, score = margin
                cells[0] += f" (at most {plural(peak, 'port')} in {window} s)"
                cells[2] += f" (score {score:g})"
            incidents = f"{m.incidents} ({m.publishes})" if t.scan else str(m.incidents)
            lines.append(row(*head, *cells, incidents, result_text(m)))
    return lines + [""]


def speed_table(r: Report) -> list[str]:
    lines = ["## 2. Detection speed", "",
             "First alert: the incident's first publish, with its rules and severity then. Confirmed: its first "
             "publish with confirmed=True. Whole scan: every probe of the attacker's card, from the first to the "
             "last.", "",
             row("Test", "Run", "First alert", "Confirmed", "Whole scan"), row(*["---"] * 5)]
    for t, measured in scans(r):
        for source in SOURCES:
            m = measured.get(source)
            head = (t.name if source == "replay" else "", source)
            if m is None:
                lines.append(row(*head, "not run yet", "", ""))
                continue
            lines.append(row(*head, alert_cell(m.first_alert), confirmed_cell(m), whole_cell(m)))
    return lines + [""]


def unmask_table(r: Report) -> list[str]:
    lines = ["## 3. Scan type and unmasking", "",
             "Scan type: the label at the first alert, and each later label from the probe it appeared. "
             "Attacker named: every address the incident named, in order. Decoys: how many of the other addresses "
             "the attacker's card claimed are in decoy_ips. Innocent blamed: any address named by any publish "
             "other than the real attacker's.", "",
             row("Test", "Run", "Expected type", "Scan type", "Attacker named", "Decoys", "Spoofed",
                 "Innocent blamed"),
             row(*["---"] * 8)]
    for t, measured in scans(r):
        for source in SOURCES:
            m = measured.get(source)
            head = (t.name, source, t.label) if source == "replay" else ("", source, "")
            if m is None:
                lines.append(row(*head, "not run yet", "", "", "", ""))
                continue
            spoofed = "–" if m.final is None else ("yes" if m.final.spoofed else "no")
            lines.append(row(*head, type_cell(m), named_cell(m), decoys_cell(m), spoofed,
                             ", ".join(m.blamed) or "none"))
    return lines + [""]


def slow_tables(r: Report) -> list[str]:
    runs = {t.file: measured for t, measured in r.runs}
    lines = ["## 4. T6: simple counter (R1) vs TRW (R3)", ""]
    if SLOW not in runs:
        return lines + ["T6 was not measured.", ""]
    r1, trw = r.config["r1"], r.config["trw"]
    window = seconds_text(r1["window_seconds"])
    lines += ["The same slow scan through both rules. R1's count and R3's score are read from the rules' own "
              "state after each record.", "",
              row("", "R1, simple counter", "R3, TRW"), row("---", "---", "---"),
              row("What it counts", f"different ports in the last {window} s",
                  f"a score: ×{trw['factor']:g} for each closed port, ÷{trw['factor']:g} for each open one "
                  f"(first tries only)"),
              row("Fires at", plural(r1["min_ports"], "port"), f"score {trw['scanner_threshold']:g}")]
    for source in SOURCES:
        m, probes = runs[SLOW].get(source), r.timelines.get(source)
        if m is None or probes is None:
            lines.append(row(f"{source}: result", "not run yet", ""))
            continue
        scores = [p.score for p in probes if p.score is not None]
        lines.append(row(f"{source}: highest value", plural(max(p.r1 for p in probes), "port"),
                         f"{max(scores, default=1.0):g}"))
        lines.append(row(f"{source}: result", fired_text(m, "R1"), fired_text(m, "R3")))
    catches = [s for s in r.sweep if s.key == "window_seconds" and SLOW in s.results
               and "R1" in s.results[SLOW].fired]
    longer = "no tested window catches it"
    if catches:
        first = min(catches, key=lambda s: s.value)
        longer = f"from window_seconds {first.value:g} on: fired at {at(first.results[SLOW].fired['R1'])}"
    lines.append(row("With a longer window (replay)", longer, "–"))
    for source in SOURCES:
        lines += ["", f"### T6 {source}, probe by probe", ""]
        probes = r.timelines.get(source)
        if probes is None:
            lines.append("not run yet")
            continue
        lines += [row("Probe", "Seconds", "Port", "Our answer", f"R1: ports in the last {window} s", "R3 score"),
                  row(*["---"] * 6)]
        decided = False
        for p in probes:
            if decided:
                score = "decided"
            elif p.repeat:
                score = "not counted again"
            elif p.answer is None:
                score = "–"
            else:
                score = f"{p.score:g}" + (f": {p.decision}, final" if p.decision else "")
                decided = p.decision is not None
            answer = "repeat" if p.repeat else (p.answer or "none")
            lines.append(row(p.n, f"{p.seconds:.1f}", p.port, answer, p.r1, score))
    return lines + [""]


def fired_text(m: Measured, rule: str) -> str:
    return f"fired at {at(m.fired[rule])}" if rule in m.fired else "missed"


def sweep_tables(r: Report) -> list[str]:
    lines = ["## 5. Changing the R1 limits", "",
             "One value at a time, in a deep copy of the config in memory (config.yaml is only read), with every "
             "recording through the whole chain. A cell is the probe after which R1 first fired, and the time "
             "since the first probe; \"missed\": R1 never fired. The last column lists the tests whose first "
             "alert or confirmation came at another probe than now (probe now → with this value).", ""]
    if not r.sweep:
        return lines + ["Not measured.", ""]
    tests = [t for t in TESTS if t.scan]
    normal = [t for t in TESTS if not t.scan]
    for key, other in (("min_ports", "window_seconds"), ("window_seconds", "min_ports")):
        settings = [s for s in r.sweep if s.key == key]
        now = next(s for s in settings if s.value == r.config["r1"][key])
        lines += [f"### {key}, with {other} {r.config['r1'][other]:g} as now", "",
                  row(key, *(t.name for t in tests), "False alarms (T1, T2)", "First alert or confirmed moved"),
                  row(*["---"] * (len(tests) + 3))]
        for s in settings:
            value = f"{s.value:g}" + (" (now)" if s is now else "")
            lines.append(row(value, *(r1_cell(s.results.get(t.file)) for t in tests),
                             false_alarms_cell(s, normal), moved_cell(s, now, tests)))
        lines.append("")
    return lines


def r1_cell(m: Measured | None) -> str:
    if m is None:
        return "not measured"
    if "R1" not in m.fired:
        return "missed"
    return f"{m.fired['R1'].probes}, {duration(m.fired['R1'].seconds)}"


def false_alarms_cell(s: Setting, normal: list) -> str:
    alarms = [f"{t.name}: {plural(s.results[t.file].incidents, 'incident')}" for t in normal
              if t.file in s.results and s.results[t.file].incidents]
    return ", ".join(alarms) or "none"


def moved_cell(s: Setting, now: Setting, tests: list) -> str:
    def probe(m: Moment | None):
        return "never" if m is None else m.probes

    parts = []
    for what, label in (("first_alert", "first alert"), ("confirmed", "confirmed")):
        moved = []
        for t in tests:
            if t.file in s.results and t.file in now.results:
                before = probe(getattr(now.results[t.file], what))
                after = probe(getattr(s.results[t.file], what))
                if after != before:
                    moved.append(f"{t.name} {before}→{after}")
        if moved:
            parts.append(f"{label}: {', '.join(moved)}")
    return "; ".join(parts) or "no"


def settings_text(config: dict) -> list[str]:
    r1, trw = config["r1"], config["trw"]
    return ["## Settings", "",
            f"Watch mode, no knocks, config.yaml as it is: r1.min_ports {r1['min_ports']}, "
            f"r1.window_seconds {r1['window_seconds']:g}, trw.factor {trw['factor']:g}, "
            f"trw.scanner_threshold {trw['scanner_threshold']:g}, "
            f"trw.normal_threshold {trw['normal_threshold']:g}, "
            f"alerts.update_seconds {config['alerts']['update_seconds']:g}.", ""]


def render(r: Report) -> str:
    """The generated part of docs/results.md."""
    lines = (settings_text(r.config) + [METHOD] + rules_table(r) + speed_table(r) + unmask_table(r)
             + slow_tables(r) + sweep_tables(r))
    return "\n".join(lines).strip("\n")


def write_block(path: Path, block: str) -> None:
    """Replaces the text between START and END, keeping everything else (written by hand).
    Writes nothing when the two marker lines are missing, doubled or out of order."""
    if not path.exists():
        raise SystemExit(f"{path} is missing: restore it from git; nothing written")
    text = path.read_text(encoding="utf-8")
    if text.count(START) != 1 or text.count(END) != 1 or text.index(START) > text.index(END):
        raise SystemExit(f"{path} needs exactly one line {START} and, after it, one line {END}; nothing written")
    head, rest = text.split(START)
    _, tail = rest.split(END)
    path.write_text(f"{head}{START}\n\n{block}\n\n{END}{tail}", encoding="utf-8")


def summary(m: Measured) -> str:
    """A few lines for the terminal: the result, then the main numbers."""
    lines = [f"{m.test.name} ({m.source}): {result_text(m)}"]
    if m.final is not None:
        spoofed = "yes" if m.final.spoofed else "no"
        lines += ["  " + "; ".join(f"{rule} {rule_cell(m, rule)}" for rule in RULES),
                  f"  first alert {alert_cell(m.first_alert)}; confirmed {confirmed_cell(m)}; "
                  f"whole scan {whole_cell(m)}",
                  f"  scan type {type_cell(m)}; attacker {named_cell(m)}; decoys {decoys_cell(m)}; "
                  f"spoofed {spoofed}; innocent blamed {', '.join(m.blamed) or 'none'}"]
    return "\n".join(lines)


def find_test(path: Path) -> Test:
    for t in TESTS:
        if t.file == path.name:
            return t
    raise SystemExit(f"{path}: not one of the test files ({', '.join(t.file for t in TESTS)})")


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="A8: measures the detector on the recordings "
                                                 "(see the module text).")
    parser.add_argument("pcaps", nargs="*", metavar="FILE.pcap",
                        help="measure only these files and print their results (writes nothing)")
    args = parser.parse_args(argv)
    config = load_config()
    pristine = copy.deepcopy(config)
    if args.pcaps:
        for path in map(Path, args.pcaps):
            source = "live" if path.parent.name == "live" else "replay"
            print(summary(measure_file(find_test(path), read(path, config), config, source)))
        return
    report = measure_all(config)
    if config != pristine:
        raise SystemExit("the loaded config changed while measuring, so nothing was written")
    write_block(RESULTS, render(report))
    print(f"wrote the generated part of {RESULTS}")


if __name__ == "__main__":
    main()

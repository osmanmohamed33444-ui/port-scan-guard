"""Publishes sample incidents so Role B can work before the detector is ready.

Saves them with db.save_incident, the same call main.py will make for real
incidents, into the database named in config.yaml. Needs no root:
    python -m tools.fake_incidents            # 6 sample incidents
    python -m tools.fake_incidents --grow     # then update one of them 5 times, every 3 s
    python -m tools.fake_incidents --block    # also add a block (the firewall is NOT changed)

Ids are fixed (uuid5 of a name), so running it again updates the same rows
instead of adding copies, as a replay does with real incidents. It never
writes a status row: the dashboard must keep saying that the detector is not
running, because it isn't.
"""
import argparse
import time
import uuid

import db
from models import Incident

KALI = ("192.168.56.20", "08:00:27:f6:ba:fa")
TARGET = "192.168.56.10"
DECOYS = ["134.7.113.146", "136.194.221.161", "154.230.218.146", "157.157.11.134", "166.239.34.133",
          "172.90.119.165", "179.176.244.81", "196.139.139.147", "215.54.168.17", "229.124.122.102"]


def fake_id(name: str) -> str:
    return uuid.uuid5(uuid.NAMESPACE_URL, f"fake-incident/{name}").hex


def samples(now: float) -> list[Incident]:
    def incident(name, start, **values):
        return Incident(id=fake_id(name), target_ip=TARGET, first_seen=now - start, **values)

    return [
        incident("syn", 300, attacker_ip=KALI[0], attacker_mac=KALI[1], last_seen=now - 292,
                 rules=["R1", "R3"], scan_type="SYN", ports_tried=1000,
                 sample_ports=[21, 22, 23, 25, 53, 80, 110, 139, 443, 445], severity="high", confirmed=True,
                 explanation="R3: 4 closed ports, score 256; R1: 46 different ports in 0.05 seconds"),
        incident("connect", 240, attacker_ip=KALI[0], attacker_mac=KALI[1], last_seen=now - 236,
                 rules=["R1", "R3"], scan_type="UNKNOWN", ports_tried=180,
                 sample_ports=[1, 3, 7, 9, 13, 17, 19, 21, 22, 23], severity="high", confirmed=True,
                 explanation="R3: 4 closed ports, score 256; scan type UNKNOWN: only closed ports so far"),
        incident("xmas", 180, attacker_ip=KALI[0], attacker_mac=KALI[1], last_seen=now - 175,
                 rules=["R2", "R3"], scan_type="XMAS", ports_tried=1000,
                 sample_ports=[22, 80, 443, 8080, 3306], severity="high", confirmed=True,
                 explanation="R2: FIN+PSH+URG to port 22; R3: 4 closed ports, score 256"),
        incident("decoy", 120, attacker_ip=KALI[0], attacker_mac=KALI[1], last_seen=now - 110,
                 rules=["R1", "R3"], scan_type="SYN", ports_tried=1000,
                 sample_ports=[22, 80, 443, 8080], severity="high", confirmed=True, decoy_ips=DECOYS,
                 explanation="real attacker 192.168.56.20, hiding behind 10 decoys (one network card)"),
        incident("spoofed", 60, attacker_ip="unknown", attacker_mac="08:00:27:aa:bb:cc", last_seen=now - 58,
                 rules=["R3"], scan_type="UNKNOWN", ports_tried=8, sample_ports=[23, 25, 110],
                 severity="medium", confirmed=False, spoofed=True,
                 explanation="R3: 4 closed ports, score 256; the claimed address 192.168.56.1 belongs "
                             "to another card, the real sender is unknown"),
        incident("hide", 20, attacker_ip="192.168.56.1", attacker_mac="0a:00:27:00:00:02", last_seen=now - 20,
                 rules=["HIDE"], scan_type="UNKNOWN", ports_tried=1, sample_ports=[22],
                 severity="low", confirmed=False, explanation="HIDE: port 22 tried 1 time without a knock"),
    ]


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Save sample incidents in the dashboard's database.")
    parser.add_argument("--grow", action="store_true", help="then update the decoy incident 5 times, every 3 s")
    parser.add_argument("--block", action="store_true", help="also add a sample block (firewall not changed)")
    args = parser.parse_args(argv)
    now = time.time()
    incidents = samples(now)
    for incident in incidents:
        db.save_incident(incident)
    print(f"saved {len(incidents)} sample incidents in {db.PATH}")
    if args.block:
        decoy = incidents[3]
        if not any(block["ip"] == decoy.attacker_ip for block in db.active_blocks(now)):
            db.add_block(decoy.attacker_ip, decoy.id, now, now + 600)
        db.set_action(decoy.id, "blocked until " + time.strftime("%H:%M", time.localtime(now + 600)))
        print(f"added a sample block of {decoy.attacker_ip} (database only; the firewall is unchanged)")
    if args.grow:
        decoy = incidents[3]
        for step in range(5):
            time.sleep(3)
            decoy.last_seen = time.time()
            decoy.ports_tried += 50
            db.save_incident(decoy)       # action None: the saved action must stay
            print(f"updated the decoy incident: {decoy.ports_tried} ports")


if __name__ == "__main__":
    main()

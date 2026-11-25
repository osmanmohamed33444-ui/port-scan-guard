from models import Incident


def test_incident_defaults():
    incident = Incident(
        id="test", attacker_ip="192.168.56.20", attacker_mac="08:00:27:00:00:20",
        target_ip="192.168.56.10", first_seen=0.0, last_seen=8.0, rules=["R1"],
        scan_type="SYN", ports_tried=46, sample_ports=[21, 22, 80], severity="high",
        confirmed=True, explanation="R1: 46 different ports in 8 seconds",
    )
    assert incident.decoy_ips == []
    assert incident.spoofed is False
    assert incident.action is None

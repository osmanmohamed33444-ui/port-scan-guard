"""Shared by the tests: lab addresses and the recordings, each read once per test run."""
from functools import cache

from capture import load_config
from replay import read_records

CONFIG = load_config()
PROTECTED = CONFIG["protected_ip"]
KNOCK_PORT = CONFIG["knock"]["udp_port"]
KALI_IP, KALI_MAC = "192.168.56.20", "08:00:27:f6:ba:fa"
WINDOWS_IP, WINDOWS_MAC = "192.168.56.1", "0a:00:27:00:00:02"
UBUNTU_MAC = "08:00:27:ef:31:a9"
# The 10 decoy addresses of t7_decoy.pcap, in address order (all outside the lab network)
T7_DECOYS = ("134.7.113.146", "136.194.221.161", "154.230.218.146", "157.157.11.134",
             "166.239.34.133", "172.90.119.165", "179.176.244.81", "196.139.139.147",
             "215.54.168.17", "229.124.122.102")


@cache
def recording(name: str) -> tuple:
    """All records of recordings/<name>. Reading is the slow part, so it happens once."""
    return tuple(read_records(f"recordings/{name}", PROTECTED, KNOCK_PORT))

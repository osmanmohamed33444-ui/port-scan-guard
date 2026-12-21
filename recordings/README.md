# Recordings

One saved recording per Role A test (T1 to T9 in docs/work-plan.md), made on 2026-11-26.
replay.py feeds them into the detector; reading them needs no root. Replaying a file must always give the same incidents.

## How they were made
On Ubuntu, while Kali (or Windows) ran the test:

    sudo tcpdump -i enp0s8 -s 96 -Z $USER -w recordings/<file> tcp or arp

- `-s 96`: only the first 96 bytes of each packet are kept (Ethernet, IP and TCP headers), so the traffic's contents are not recorded.
- `tcp or arp`: TCP for the scans and our replies; ARP because it ties each MAC address to its real IP, which unmasking (A6) needs.
- Check any file with `tcpdump -nn -r recordings/<file>` (add `-e` to see MAC addresses).

## Lab addresses
| Machine | IP | MAC |
|---|---|---|
| Ubuntu (protected) | 192.168.56.10 | 08:00:27:ef:31:a9 |
| Kali (attacker) | 192.168.56.20 | 08:00:27:f6:ba:fa |
| Windows host (admin) | 192.168.56.1 | 0a:00:27:00:00:02 |

Open ports on Ubuntu: 22 (SSH) and 8080 (website).

## In every file: the operator's own SSH session
Every file also contains the operator's SSH session from Windows (192.168.56.1, source port 64083) that was already open when tcpdump started. Most of it is a burst of small packets in the first seconds. It is normal traffic and must never cause an alert.

## The files
| File | Test | What it contains | Expected result |
|---|---|---|---|
| t1_web.pcap | T1 normal web traffic | 50 curl visits from Kali to port 8080, all answered, no RST | No scan alert |
| t2_ssh.pcap | T2 normal SSH login | One new SSH login from Windows. After a normal session the Windows client ended it with a RST instead of a FIN (from port 62202). That RST must not count as a failed attempt. | No scan alert |
| t3_syn.pcap | T3 fast SYN scan | `nmap -sS -p 1-1000`: 1000 SYNs in 1.4 s. Port 22 answered SYN-ACK, then Kali sent RST; the other 999 ports got our RST. | R1 + R3 alert, attacker 192.168.56.20, labeled SYN |
| t4_connect.pcap | T4 fast full-connection scan | `nmap -sT -p 1-1000`: 1000 SYNs in 1.2 s. Full handshake on 22 (Kali completed it with ACK), then RST from Kali 14 ms later, before any data; 999 RST from us. | R1 + R3 alert, labeled CONNECT |
| t5_null.pcap | T5 stealth scan | `nmap -sN -p 1-1000`: 1001 probes with no flags (22 tried twice and stays silent, because it is open); 999 RST from us | R2 alert, labeled NULL |
| t5_fin.pcap | T5 stealth scan | `nmap -sF -p 1-1000`: same, with only FIN set | R2 alert, labeled FIN |
| t5_xmas.pcap | T5 stealth scan | `nmap -sX -p 1-1000`: same, with FIN+PSH+URG | R2 alert, labeled XMAS |
| t6_slow.pcap | T6 slow scan | `nmap -sS -T1 -p 20-40,8080`: 24 SYNs exactly 15.0 s apart over 5 min 45 s (22 ports, plus 2 repeats, both to closed port 21, from new source ports 62640 and 62642). 22 and 8080 open, 20 closed (22 RST from us, counting the repeats). | R1 misses it (never 15 ports in 10 s); R3 catches it after a few closed ports. Repeats to a port already seen must not change the score again. Labeled SYN (Kali answered our SYN-ACK on 22 and 8080 with RST). |
| t7_decoy.pcap | T7 decoy scan | `nmap -sS -D RND:10 -p 1-1000`, NAT adapters unplugged: 11,000 SYNs from 11 claimed sources (Kali plus 10 random addresses, one of them the multicast address 229.124.122.102), 1000 each, all from Kali's MAC. Ubuntu answered only 192.168.56.20 (999 RST). | One incident: attacker 192.168.56.20, the 10 others in decoy_ips, none blamed; labeled SYN |
| t8_spoof.pcap | T8 spoofed source | Scapy: 30 SYNs to ports 1-30 claiming 192.168.56.1 (source port 40123), sent from Kali's MAC. Ubuntu answered to Windows' real MAC (29 RST; the SYN-ACK for 22 was sent 5 times in all, because no reply came), and Windows never replied. ARP shows Kali asking as 192.168.56.20, and Windows' real MAC for 192.168.56.1. | Flagged as spoofed; 192.168.56.1 is not blamed, Kali's MAC/IP is named; labeled UNKNOWN (our SYN-ACK went to Windows' card, so the scanner's reaction was never seen) |
| t9_repeat.pcap | T9 repeated scan | The T3 scan 4 times (two back-to-back pairs, 6.6 s apart): 4000 SYNs, 3996 RST from us, 4 nmap runs with different source ports | One merged incident, not 4 or more alerts; labeled SYN |

## Live runs (recordings/live/)
The A8 live half, run on 2026-11-30: every test above again, with main.py running live on Ubuntu while tcpdump recorded (the exact commands are in docs/results.md, "Live runs"). There are 11 .pcap files and 11 matching .txt files, one pair per test T1 to T9, named like the files above (t3_syn.pcap and t3_syn.txt). Each .txt is main.py's own terminal output for that run.

The clock in the .txt files is UTC. These runs were made while this VM's clock was set to UTC; the VM moved to Asia/Jerusalem (UTC+2) on 2026-12-21. The .txt files print wall-clock times, for example "last seen 11:59:29" in t3_syn.txt, and the same run today would print 13:59:29. Add two hours to read them as local time.

Nothing measured is affected: the timestamps in the .pcap files are absolute (Unix time, the same in every timezone), the rules work on packet time, and every number in docs/results.md stands. `python -m tools.measure`, rerun after the move, writes exactly the same tables.

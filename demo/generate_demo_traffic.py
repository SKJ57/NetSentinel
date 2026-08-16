#!/usr/bin/env python3
"""
NetSentinel — Demo Traffic Generator
Generates a synthetic PCAP file containing realistic attack-like traffic patterns
for demonstrating the detection pipeline without attacking real systems.

Generated patterns:
  1. Normal background traffic (HTTP, DNS, HTTPS)
  2. Port scan (one host scanning many ports on a target)
  3. Brute-force SSH connection attempts
  4. SYN flood burst
  5. Suspicious DNS activity (high frequency, long queries)
  6. Large outbound data transfer (possible exfiltration)

Usage:
  python demo/generate_demo_traffic.py
  python demo/generate_demo_traffic.py --output demo/custom.pcap
"""

import argparse
import os
import random
import string
import sys
from datetime import datetime, timedelta

try:
    from scapy.all import (
        IP, TCP, UDP, ICMP, DNS, DNSQR, Ether, Raw, RandShort, wrpcap
    )
except ImportError:
    print("[!] Scapy is required: pip install scapy")
    sys.exit(1)


def random_ip(prefix="10.0."):
    """Generate a random internal IP."""
    return f"{prefix}{random.randint(1, 254)}.{random.randint(1, 254)}"


def random_external_ip():
    """Generate a random external IP."""
    return f"{random.choice([52, 93, 104, 142, 185, 203])}.{random.randint(1, 254)}.{random.randint(1, 254)}.{random.randint(1, 254)}"


def random_domain():
    """Generate a random domain name."""
    tlds = ["com", "net", "org", "io", "co"]
    words = ["cloud", "api", "cdn", "data", "web", "app", "mail", "auth", "login", "service"]
    return f"{random.choice(words)}{random.randint(1,99)}.{random.choice(tlds)}"


def random_long_domain():
    """Generate a suspiciously long domain name (DNS tunneling indicator)."""
    subdomain = ''.join(random.choices(string.ascii_lowercase + string.digits, k=random.randint(40, 63)))
    return f"{subdomain}.tunnel.suspicious-domain.com"


def generate_normal_traffic(packets, base_time, attacker, target, dns_server):
    """Generate normal background network traffic."""
    normal_hosts = [random_ip() for _ in range(8)]
    web_servers = [random_external_ip() for _ in range(5)]

    for i in range(120):
        t = base_time + timedelta(seconds=random.uniform(0, 180))
        src = random.choice(normal_hosts)
        dst = random.choice(web_servers)

        # HTTPS traffic
        if random.random() < 0.4:
            sport = random.randint(49152, 65535)
            # SYN
            packets.append((t, IP(src=src, dst=dst, ttl=64) / TCP(sport=sport, dport=443, flags="S")))
            t += timedelta(milliseconds=random.randint(5, 50))
            # SYN-ACK
            packets.append((t, IP(src=dst, dst=src, ttl=52) / TCP(sport=443, dport=sport, flags="SA")))
            t += timedelta(milliseconds=random.randint(1, 10))
            # ACK
            packets.append((t, IP(src=src, dst=dst, ttl=64) / TCP(sport=sport, dport=443, flags="A")))
            # Data
            for _ in range(random.randint(2, 8)):
                t += timedelta(milliseconds=random.randint(10, 200))
                size = random.randint(100, 1400)
                packets.append((t, IP(src=random.choice([src, dst]), dst=random.choice([src, dst]), ttl=64) /
                               TCP(sport=sport, dport=443, flags="PA") / Raw(load=os.urandom(size))))

        # DNS queries
        if random.random() < 0.3:
            domain = random_domain()
            packets.append((t, IP(src=src, dst=dns_server, ttl=64) /
                           UDP(sport=random.randint(49152, 65535), dport=53) /
                           DNS(rd=1, qd=DNSQR(qname=domain))))
            t += timedelta(milliseconds=random.randint(5, 30))
            packets.append((t, IP(src=dns_server, dst=src, ttl=64) /
                           UDP(sport=53, dport=random.randint(49152, 65535)) /
                           DNS(rd=1, qd=DNSQR(qname=domain), rcode=0)))

        # HTTP traffic
        if random.random() < 0.2:
            sport = random.randint(49152, 65535)
            packets.append((t, IP(src=src, dst=dst, ttl=64) / TCP(sport=sport, dport=80, flags="S")))
            t += timedelta(milliseconds=random.randint(5, 50))
            packets.append((t, IP(src=dst, dst=src, ttl=52) / TCP(sport=80, dport=sport, flags="SA")))
            t += timedelta(milliseconds=random.randint(1, 10))
            packets.append((t, IP(src=src, dst=dst, ttl=64) / TCP(sport=sport, dport=80, flags="A")))

        # ICMP pings
        if random.random() < 0.1:
            packets.append((t, IP(src=src, dst=dst, ttl=64) / ICMP()))

    print(f"  [+] Generated {len(packets)} normal background packets")
    return packets


def generate_port_scan(packets, base_time, attacker, target):
    """
    Generate a port scan pattern:
    - One source scanning many ports on one target
    - Mostly SYN-only (no SYN-ACK response = filtered/closed)
    - A few open ports respond with SYN-ACK
    """
    scan_start = base_time + timedelta(seconds=30)
    open_ports = {22, 80, 443, 8080}
    scan_ports = list(range(1, 100)) + list(range(135, 146)) + list(range(443, 450)) + \
                 list(range(3300, 3400)) + list(range(8000, 8100))
    random.shuffle(scan_ports)
    scan_ports = scan_ports[:random.randint(35, 50)]

    for i, port in enumerate(scan_ports):
        t = scan_start + timedelta(milliseconds=i * random.randint(80, 300))
        sport = random.randint(49152, 65535)

        # SYN packet from attacker
        packets.append((t, IP(src=attacker, dst=target, ttl=64) /
                        TCP(sport=sport, dport=port, flags="S")))

        # Only open ports respond
        if port in open_ports:
            t += timedelta(milliseconds=random.randint(1, 10))
            packets.append((t, IP(src=target, dst=attacker, ttl=64) /
                            TCP(sport=port, dport=sport, flags="SA")))
            t += timedelta(milliseconds=random.randint(1, 5))
            # RST to close (stealth scan behavior)
            packets.append((t, IP(src=attacker, dst=target, ttl=64) /
                            TCP(sport=sport, dport=port, flags="R")))
        else:
            # Closed ports send RST
            if random.random() < 0.6:
                t += timedelta(milliseconds=random.randint(1, 10))
                packets.append((t, IP(src=target, dst=attacker, ttl=64) /
                                TCP(sport=port, dport=sport, flags="RA")))

    count = len([p for p in packets if p not in packets[:len(packets)]])
    print(f"  [+] Generated port scan: {attacker} -> {target} ({len(scan_ports)} ports)")
    return packets


def generate_brute_force(packets, base_time, attacker, target):
    """
    Generate SSH brute-force pattern:
    - Repeated TCP connections to port 22
    - Quick connect-disconnect cycles
    """
    bf_start = base_time + timedelta(seconds=65)

    for i in range(25):
        t = bf_start + timedelta(seconds=i * random.uniform(1.5, 4.0))
        sport = random.randint(49152, 65535)

        # SYN
        packets.append((t, IP(src=attacker, dst=target, ttl=64) /
                        TCP(sport=sport, dport=22, flags="S")))
        t += timedelta(milliseconds=random.randint(2, 15))

        # SYN-ACK
        packets.append((t, IP(src=target, dst=attacker, ttl=64) /
                        TCP(sport=22, dport=sport, flags="SA")))
        t += timedelta(milliseconds=random.randint(1, 5))

        # ACK (connection established)
        packets.append((t, IP(src=attacker, dst=target, ttl=64) /
                        TCP(sport=sport, dport=22, flags="A")))

        # Small data exchange (SSH banner + auth attempt)
        t += timedelta(milliseconds=random.randint(50, 200))
        packets.append((t, IP(src=target, dst=attacker, ttl=64) /
                        TCP(sport=22, dport=sport, flags="PA") /
                        Raw(load=b"SSH-2.0-OpenSSH_8.9\r\n")))

        t += timedelta(milliseconds=random.randint(100, 500))
        packets.append((t, IP(src=attacker, dst=target, ttl=64) /
                        TCP(sport=sport, dport=22, flags="PA") /
                        Raw(load=os.urandom(random.randint(50, 150)))))

        # RST or FIN (connection terminated = likely auth failure)
        t += timedelta(milliseconds=random.randint(200, 800))
        if i < 22:  # Most attempts fail
            packets.append((t, IP(src=target, dst=attacker, ttl=64) /
                            TCP(sport=22, dport=sport, flags="R")))
        else:  # Last few "succeed" (connection stays longer)
            for _ in range(random.randint(3, 6)):
                t += timedelta(milliseconds=random.randint(100, 500))
                packets.append((t, IP(src=attacker, dst=target, ttl=64) /
                                TCP(sport=sport, dport=22, flags="PA") /
                                Raw(load=os.urandom(random.randint(100, 500)))))

    print(f"  [+] Generated brute-force SSH: {attacker} -> {target}:22 (25 attempts)")
    return packets


def generate_syn_flood(packets, base_time, attacker, target):
    """Generate a SYN flood burst."""
    flood_start = base_time + timedelta(seconds=100)

    for i in range(300):
        t = flood_start + timedelta(milliseconds=i * random.randint(5, 30))
        sport = random.randint(1024, 65535)
        # Spoofed source IPs mixed with attacker IP
        if random.random() < 0.3:
            src = attacker
        else:
            src = f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"

        packets.append((t, IP(src=src, dst=target, ttl=random.randint(40, 128)) /
                        TCP(sport=sport, dport=80, flags="S")))

        # Very few SYN-ACKs (server overwhelmed)
        if random.random() < 0.05:
            t += timedelta(milliseconds=random.randint(50, 500))
            packets.append((t, IP(src=target, dst=src, ttl=64) /
                            TCP(sport=80, dport=sport, flags="SA")))

    print(f"  [+] Generated SYN flood: -> {target}:80 (300 SYNs)")
    return packets


def generate_dns_anomaly(packets, base_time, attacker, dns_server):
    """
    Generate suspicious DNS activity:
    - High query frequency
    - Unusually long domain names
    - Some NXDOMAIN responses
    """
    dns_start = base_time + timedelta(seconds=130)

    for i in range(80):
        t = dns_start + timedelta(milliseconds=i * random.randint(100, 500))
        sport = random.randint(49152, 65535)

        # Mix of normal and suspicious queries
        if random.random() < 0.4:
            domain = random_long_domain()
            rcode = random.choice([0, 0, 3, 3, 3])  # More NXDOMAINs for suspicious queries
        else:
            domain = random_domain()
            rcode = random.choice([0, 0, 0, 0, 3])

        # DNS query
        packets.append((t, IP(src=attacker, dst=dns_server, ttl=64) /
                        UDP(sport=sport, dport=53) /
                        DNS(rd=1, qd=DNSQR(qname=domain))))

        # DNS response
        t += timedelta(milliseconds=random.randint(5, 50))
        packets.append((t, IP(src=dns_server, dst=attacker, ttl=64) /
                        UDP(sport=53, dport=sport) /
                        DNS(rd=1, qd=DNSQR(qname=domain), rcode=rcode)))

    print(f"  [+] Generated DNS anomaly: {attacker} -> {dns_server} (80 queries, long domains)")
    return packets


def generate_exfiltration(packets, base_time, attacker, exfil_server):
    """
    Generate large outbound data transfer:
    - Established TCP connection to rare external IP
    - Large data payloads going outbound
    """
    exfil_start = base_time + timedelta(seconds=155)
    sport = random.randint(49152, 65535)

    # Connection setup
    t = exfil_start
    packets.append((t, IP(src=attacker, dst=exfil_server, ttl=64) /
                    TCP(sport=sport, dport=443, flags="S")))
    t += timedelta(milliseconds=10)
    packets.append((t, IP(src=exfil_server, dst=attacker, ttl=48) /
                    TCP(sport=443, dport=sport, flags="SA")))
    t += timedelta(milliseconds=5)
    packets.append((t, IP(src=attacker, dst=exfil_server, ttl=64) /
                    TCP(sport=sport, dport=443, flags="A")))

    # Large data transfer (attacker -> external, simulating exfiltration)
    total_exfil_bytes = 0
    for i in range(200):
        t += timedelta(milliseconds=random.randint(10, 100))
        payload_size = random.randint(1200, 1460)  # near MTU
        total_exfil_bytes += payload_size
        packets.append((t, IP(src=attacker, dst=exfil_server, ttl=64) /
                        TCP(sport=sport, dport=443, flags="PA") /
                        Raw(load=os.urandom(payload_size))))

        # Small ACKs coming back
        if i % 3 == 0:
            t += timedelta(milliseconds=random.randint(5, 20))
            packets.append((t, IP(src=exfil_server, dst=attacker, ttl=48) /
                            TCP(sport=443, dport=sport, flags="A")))

    print(f"  [+] Generated exfiltration: {attacker} -> {exfil_server} ({total_exfil_bytes / 1024:.0f} KB)")
    return packets


def main():
    parser = argparse.ArgumentParser(
        description="NetSentinel — Generate demo PCAP with attack patterns"
    )
    parser.add_argument(
        "--output", "-o",
        default="demo/sample_traffic.pcap",
        help="Output PCAP file path (default: demo/sample_traffic.pcap)"
    )
    parser.add_argument(
        "--seed", "-s",
        type=int, default=42,
        help="Random seed for reproducibility (default: 42)"
    )
    args = parser.parse_args()

    random.seed(args.seed)

    # Network actors
    attacker = "192.168.1.50"
    target = "192.168.1.10"
    dns_server = "192.168.1.1"
    exfil_server = "185.234.72.19"
    base_time = datetime(2026, 8, 14, 10, 30, 0)

    print("\n" + "=" * 60)
    print("  NetSentinel -- Demo Traffic Generator")
    print("=" * 60)
    print(f"\n  Attacker:    {attacker}")
    print(f"  Target:      {target}")
    print(f"  DNS Server:  {dns_server}")
    print(f"  Exfil Dest:  {exfil_server}")
    print(f"  Base Time:   {base_time}")
    print(f"  Output:      {args.output}")
    print()

    packets = []

    # Generate all traffic patterns
    print("  Generating traffic patterns...")
    packets = generate_normal_traffic(packets, base_time, attacker, target, dns_server)
    packets = generate_port_scan(packets, base_time, attacker, target)
    packets = generate_brute_force(packets, base_time, attacker, target)
    packets = generate_syn_flood(packets, base_time, attacker, target)
    packets = generate_dns_anomaly(packets, base_time, attacker, dns_server)
    packets = generate_exfiltration(packets, base_time, attacker, exfil_server)

    # Sort by timestamp
    packets.sort(key=lambda x: x[0])

    # Build Scapy packet list with correct timestamps
    scapy_packets = []
    epoch_base = base_time.timestamp()
    for t, pkt in packets:
        # Set the packet time
        pkt.time = t.timestamp()
        scapy_packets.append(pkt)

    # Ensure output directory exists
    os.makedirs(os.path.dirname(args.output) if os.path.dirname(args.output) else ".", exist_ok=True)

    # Write PCAP
    wrpcap(args.output, scapy_packets)

    print(f"\n  [OK] Generated {len(scapy_packets)} packets")
    print(f"  [OK] Saved to: {args.output}")
    print(f"\n  To analyze with NetSentinel:")
    print(f"    python run.py --pcap {args.output}")
    print(f"    python run.py --demo")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()

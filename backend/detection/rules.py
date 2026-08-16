"""
NetSentinel — Behavioral Detection Rules
5 contextual, behavioral detection rules with MITRE ATT&CK mapping.
Each rule analyzes aggregated flow/source statistics, NOT individual packets.
"""

import ipaddress
from typing import List
from datetime import datetime
from backend.models import SecurityEvent, Severity, DetectionSource
from backend.processing.flow_aggregator import FlowAggregator
from backend.config import settings


def _clamp(val: int, lo: int = 0, hi: int = 100) -> int:
    return max(lo, min(hi, int(val)))


# IPs that should never be treated as scanners — public DNS resolvers,
# CDN health-checkers, NTP servers, etc.
TRUSTED_SOURCES = {
    # Cloudflare DNS
    "1.1.1.1", "1.0.0.1",
    # Google DNS
    "8.8.8.8", "8.8.4.4",
    # Quad9 DNS
    "9.9.9.9", "149.112.112.112",
    # OpenDNS
    "208.67.222.222", "208.67.220.220",
    # NTP pool (common)
    "216.239.35.0", "216.239.35.4",
}


# ─── RULE 1: Port Scan Detection ─────────────────────────────────────────────

def detect_port_scan(aggregator: FlowAggregator) -> List[SecurityEvent]:
    """
    Detect horizontal/vertical port scanning by looking for:
    - A single source contacting many unique destination ports
    - High SYN count with low connection success ratio
    MITRE: T1046 — Network Service Discovery
    """
    events = []
    for src_ip, stats in aggregator.source_stats.items():
        # Skip whitelisted resolvers / trusted infrastructure
        if src_ip in TRUSTED_SOURCES:
            continue

        dst_ports = stats['dst_ports']
        port_count = len(dst_ports)

        if port_count < settings.PORT_SCAN_THRESHOLD:
            continue

        syn_count = stats.get('syn_count', 0)
        ack_count = stats.get('ack_count', 0)
        conn_success = min(1.0, ack_count / max(1, syn_count))

        severity = Severity.HIGH if port_count > 30 else Severity.MEDIUM
        # Confidence increases with more ports and lower success ratio
        confidence = _clamp(
            (port_count / max(1, settings.PORT_SCAN_THRESHOLD)) * 40
            + (1.0 - conn_success) * 40
            + (min(syn_count, 200) / 200) * 20
        )
        risk_score = _clamp(confidence + (15 if severity == Severity.HIGH else 0))

        # Find most-targeted destination
        dst_ips_from_flows = set()
        for flow in aggregator.get_flows():
            if flow.src_ip == src_ip:
                dst_ips_from_flows.add(flow.dst_ip)

        target_str = ", ".join(list(dst_ips_from_flows)[:3])

        events.append(SecurityEvent(
            timestamp=datetime.utcnow(),
            source_ip=src_ip,
            destination_ip=target_str if len(dst_ips_from_flows) == 1 else None,
            detection="Port Scan",
            severity=severity,
            confidence=confidence,
            risk_score=risk_score,
            description=f"PORT SCAN DETECTED: {src_ip} scanned {port_count} ports across {len(dst_ips_from_flows)} hosts",
            evidence=[
                {"metric": "Unique destination ports", "value": port_count},
                {"metric": "SYN packets sent", "value": syn_count},
                {"metric": "Connection success ratio", "value": f"{conn_success:.1%}"},
                {"metric": "Target hosts", "value": len(dst_ips_from_flows)},
                {"metric": "Detection window", "value": f"{settings.PORT_SCAN_WINDOW_SEC}s"},
            ],
            mitre_technique="Network Service Discovery",
            mitre_id="T1046",
            detection_source=DetectionSource.RULE,
        ))
    return events


# ─── RULE 2: Brute Force Detection ───────────────────────────────────────────

def detect_brute_force(aggregator: FlowAggregator) -> List[SecurityEvent]:
    """
    Detect repeated connection attempts to authentication services.
    Looks for many connections to SSH(22), RDP(3389), FTP(21), Telnet(23).
    MITRE: T1110 — Brute Force
    """
    events = []
    for src_ip, stats in aggregator.source_stats.items():
        auth_ports_contacted = [p for p in stats['dst_ports'] if p in settings.AUTH_PORTS]
        if not auth_ports_contacted:
            continue

        # Count flows to auth services
        auth_connections = 0
        auth_targets = set()
        target_services = set()
        for flow in aggregator.get_flows():
            if flow.src_ip == src_ip and flow.dst_port in settings.AUTH_PORTS:
                auth_connections += 1  # count flows, not packets
                auth_targets.add(flow.dst_ip)
                svc_name = {22: "SSH", 23: "Telnet", 3389: "RDP", 21: "FTP"}.get(flow.dst_port, f"Port {flow.dst_port}")
                target_services.add(svc_name)

        # Use connection count based on RST (likely failures)
        rst_count = sum(
            f.rst_count for f in aggregator.get_flows()
            if f.src_ip == src_ip and f.dst_port in settings.AUTH_PORTS
        )

        if auth_connections >= settings.BRUTE_FORCE_THRESHOLD:
            confidence = _clamp(
                (auth_connections / max(1, settings.BRUTE_FORCE_THRESHOLD)) * 60
                + (rst_count / max(1, auth_connections)) * 40
            )

            events.append(SecurityEvent(
                timestamp=datetime.utcnow(),
                source_ip=src_ip,
                destination_ip=list(auth_targets)[0] if len(auth_targets) == 1 else None,
                detection="Brute Force",
                severity=Severity.HIGH,
                confidence=confidence,
                risk_score=_clamp(confidence + 10),
                description=f"Possible brute-force behavior: {auth_connections} packets to {', '.join(target_services)} on {len(auth_targets)} host(s)",
                evidence=[
                    {"metric": "Authentication service connections", "value": auth_connections},
                    {"metric": "Target services", "value": ", ".join(target_services)},
                    {"metric": "Target hosts", "value": len(auth_targets)},
                    {"metric": "RST packets (possible failures)", "value": rst_count},
                    {"metric": "Detection window", "value": f"{settings.BRUTE_FORCE_WINDOW_SEC}s"},
                ],
                mitre_technique="Brute Force",
                mitre_id="T1110",
                detection_source=DetectionSource.RULE,
            ))
    return events


# ─── RULE 3: SYN Flood / DoS Detection ───────────────────────────────────────

def detect_syn_flood(aggregator: FlowAggregator) -> List[SecurityEvent]:
    """
    Detect SYN flood patterns:
    - Unusually high SYN rate directed at a specific target
    - Very low connection success (SYN-ACK response) ratio
    MITRE: T1498 — Network Denial of Service
    """
    events = []

    # Calculate time window from the packet timeline
    timeline = sorted(aggregator.timeline.keys())
    window_sec = max(1, (timeline[-1] - timeline[0])) if len(timeline) > 1 else settings.SYN_FLOOD_WINDOW_SEC

    # Aggregate by target IP
    target_stats = {}
    for flow in aggregator.get_flows():
        if flow.dst_ip not in target_stats:
            target_stats[flow.dst_ip] = {'syn': 0, 'ack': 0, 'sources': set()}
        target_stats[flow.dst_ip]['syn'] += flow.syn_count
        target_stats[flow.dst_ip]['ack'] += flow.ack_count
        if flow.syn_count > 0:
            target_stats[flow.dst_ip]['sources'].add(flow.src_ip)

    for dst_ip, stats in target_stats.items():
        syn_count = stats['syn']
        ack_count = stats['ack']

        syn_rate = syn_count / max(1, window_sec)
        conn_success = min(1.0, ack_count / max(1, syn_count))

        if syn_rate >= settings.SYN_FLOOD_RATE and conn_success < 0.20:
            severity = Severity.CRITICAL if syn_rate > 500 else Severity.HIGH
            confidence = _clamp(
                (syn_rate / max(1, settings.SYN_FLOOD_RATE)) * 50
                + (1.0 - conn_success) * 50
            )

            # Choose the most prolific source, or indicate distributed
            sources = list(stats['sources'])
            src_ip = sources[0] if len(sources) == 1 else f"Multiple ({len(sources)} IPs)"

            events.append(SecurityEvent(
                timestamp=datetime.utcnow(),
                source_ip=src_ip,
                destination_ip=dst_ip,
                detection="SYN Flood",
                severity=severity,
                confidence=confidence,
                risk_score=_clamp(confidence + 20),
                description=f"POSSIBLE SYN FLOOD: {syn_count} SYN packets at {syn_rate:.0f}/sec with {conn_success:.1%} success targeting {dst_ip}",
                evidence=[
                    {"metric": "Total SYN packets", "value": syn_count},
                    {"metric": "SYN rate", "value": f"{syn_rate:.1f}/sec"},
                    {"metric": "Connection success ratio", "value": f"{conn_success:.1%}"},
                    {"metric": "Unique source IPs", "value": len(sources)},
                    {"metric": "Time window", "value": f"{window_sec}s"},
                ],
                mitre_technique="Network Denial of Service",
                mitre_id="T1498",
                detection_source=DetectionSource.RULE,
            ))
    return events


# ─── RULE 4: DNS Anomaly Detection ───────────────────────────────────────────

def detect_dns_anomaly(aggregator: FlowAggregator) -> List[SecurityEvent]:
    """
    Detect suspicious DNS activity:
    - High DNS query frequency from a single source
    - High NXDOMAIN (failure) ratio
    MITRE: T1071.004 — Application Layer Protocol: DNS
    """
    events = []
    for src_ip, stats in aggregator.source_stats.items():
        dns_query_count = stats.get('dns_query_count', 0)

        if dns_query_count < settings.DNS_ANOMALY_THRESHOLD:
            continue

        # Aggregate DNS metrics from flows
        total_queries = 0
        total_failures = 0
        dns_targets = set()
        for flow in aggregator.get_flows():
            if flow.src_ip == src_ip and flow.dns_query_count > 0:
                total_queries += flow.dns_query_count
                total_failures += flow.dns_failure_count
                dns_targets.add(flow.dst_ip)

        failure_ratio = total_failures / max(1, total_queries)
        severity = Severity.HIGH if failure_ratio > 0.4 else Severity.MEDIUM
        confidence = _clamp(
            (total_queries / max(1, settings.DNS_ANOMALY_THRESHOLD)) * 50
            + failure_ratio * 50
        )

        events.append(SecurityEvent(
            timestamp=datetime.utcnow(),
            source_ip=src_ip,
            destination_ip=list(dns_targets)[0] if len(dns_targets) == 1 else None,
            detection="DNS Anomaly",
            severity=severity,
            confidence=confidence,
            risk_score=_clamp(confidence + 5),
            description=f"SUSPICIOUS DNS ACTIVITY: {total_queries} queries with {failure_ratio:.0%} failure rate",
            evidence=[
                {"metric": "Total DNS queries", "value": total_queries},
                {"metric": "Failed queries (NXDOMAIN)", "value": total_failures},
                {"metric": "Failure ratio", "value": f"{failure_ratio:.1%}"},
                {"metric": "DNS servers contacted", "value": len(dns_targets)},
            ],
            mitre_technique="Application Layer Protocol: DNS",
            mitre_id="T1071.004",
            detection_source=DetectionSource.RULE,
        ))
    return events


# ─── RULE 5: Large Outbound Transfer / Possible Exfiltration ─────────────────

def detect_exfiltration(aggregator: FlowAggregator) -> List[SecurityEvent]:
    """
    Detect unusually large outbound data transfers.
    - Total outbound bytes from a source exceeds threshold
    - Traffic to uncommon external destinations
    MITRE: T1048 — Exfiltration Over Alternative Protocol
    """
    events = []

    # Determine internal network prefix (heuristic: most common /16)
    for src_ip, stats in aggregator.source_stats.items():
        outbound = stats.get('outbound_bytes', 0)

        if outbound < settings.EXFILTRATION_BYTES_THRESHOLD:
            continue

        # Find external destinations
        external_dests = set()
        for flow in aggregator.get_flows():
            if flow.src_ip == src_ip:
                # Heuristic: consider non-RFC1918 as external
                dst = flow.dst_ip
                try:
                    if ipaddress.ip_address(dst).is_private:
                        continue
                except ValueError:
                    continue
                external_dests.add(dst)

        if not external_dests:
            continue  # Only flag if sending to external IPs

        mb = outbound / (1024 * 1024)
        confidence = _clamp(
            (outbound / max(1, settings.EXFILTRATION_BYTES_THRESHOLD)) * 70
            + min(len(external_dests) * 10, 30)
        )

        events.append(SecurityEvent(
            timestamp=datetime.utcnow(),
            source_ip=src_ip,
            destination_ip=list(external_dests)[0] if len(external_dests) == 1 else None,
            detection="Data Exfiltration",
            severity=Severity.HIGH,
            confidence=confidence,
            risk_score=_clamp(confidence + 10),
            description=f"POSSIBLE DATA EXFILTRATION: {mb:.1f} MB sent to {len(external_dests)} external destination(s)",
            evidence=[
                {"metric": "Outbound data volume", "value": f"{mb:.1f} MB"},
                {"metric": "External destinations", "value": ", ".join(list(external_dests)[:5])},
                {"metric": "Detection threshold", "value": f"{settings.EXFILTRATION_BYTES_THRESHOLD / (1024*1024):.0f} MB"},
            ],
            mitre_technique="Exfiltration Over Alternative Protocol",
            mitre_id="T1048",
            detection_source=DetectionSource.RULE,
        ))
    return events

import threading
from collections import defaultdict, Counter
from typing import List
from datetime import datetime
from backend.models import NetworkPacket, NetworkFlow


class FlowAggregator:
    def __init__(self):
        self._lock = threading.Lock()
        self.flows = {}
        self.completed_flows = []

        self.total_packets = 0
        self.total_bytes = 0
        self.protocol_counts = Counter()

        self.source_stats = defaultdict(lambda: {
            'packet_count': 0,
            'bytes_count': 0,
            'dst_ports': set(),
            'syn_count': 0,
            'ack_count': 0,
            'dns_query_count': 0,
            'outbound_bytes': 0,
        })
        self.unique_hosts = set()
        self.timeline = defaultdict(int)

    def add_packet(self, packet: NetworkPacket):
        with self._lock:
            self.total_packets += 1
            self.total_bytes += packet.size
            self.protocol_counts[packet.protocol] += 1
            self.unique_hosts.add(packet.src_ip)
            self.unique_hosts.add(packet.dst_ip)

            ts_sec = int(packet.timestamp.timestamp())
            self.timeline[ts_sec] += 1

            src_stat = self.source_stats[packet.src_ip]
            src_stat['packet_count'] += 1
            src_stat['bytes_count'] += packet.size
            if packet.dst_port is not None:
                src_stat['dst_ports'].add(packet.dst_port)
            if packet.flags and 'S' in packet.flags:
                src_stat['syn_count'] += 1
            if packet.flags and 'A' in packet.flags:
                src_stat['ack_count'] += 1

            # DNS tracking
            if packet.dns_query and packet.dst_port == 53:
                src_stat['dns_query_count'] += 1
            if packet.dns_response_code is not None and packet.dns_response_code != 0 and packet.src_port == 53:
                dst_stat = self.source_stats[packet.dst_ip]
                dst_stat.setdefault('dns_failure_count', 0)
                dst_stat['dns_failure_count'] += 1

            src_stat['outbound_bytes'] += packet.size

            # ── Flow key ────────────────────────────────────────────────────
            if packet.src_port and packet.dst_port:
                endpoints = sorted(
                    [(packet.src_ip, packet.src_port), (packet.dst_ip, packet.dst_port)]
                )
                key = (endpoints[0][0], endpoints[0][1], endpoints[1][0], endpoints[1][1], packet.protocol)
            else:
                endpoints = sorted([packet.src_ip, packet.dst_ip])
                key = (endpoints[0], endpoints[1], packet.protocol)

            if key not in self.flows:
                self.flows[key] = NetworkFlow(
                    src_ip=packet.src_ip,
                    dst_ip=packet.dst_ip,
                    src_port=packet.src_port,
                    dst_port=packet.dst_port,
                    protocol=packet.protocol,
                    start_time=packet.timestamp,
                    end_time=packet.timestamp,
                )
                self.flows[key]._dst_ports = set()
                self.flows[key]._dst_ips = set()

            flow = self.flows[key]
            flow.end_time = packet.timestamp
            flow.duration = (flow.end_time - flow.start_time).total_seconds()
            flow.packet_count += 1
            flow.bytes_total += packet.size

            # Directional byte/packet tracking (heuristic: src == flow.src_ip → sent)
            if packet.src_ip == flow.src_ip:
                flow.bytes_sent += packet.size
                flow.in_pkts += 1
            else:
                flow.bytes_received += packet.size
                flow.out_pkts += 1

            # Port/IP sets
            if packet.dst_port is not None:
                flow._dst_ports.add(packet.dst_port)
            flow._dst_ips.add(packet.dst_ip)

            # TCP flags
            if packet.flags:
                if 'S' in packet.flags: flow.syn_count += 1
                if 'A' in packet.flags: flow.ack_count += 1
                if 'R' in packet.flags: flow.rst_count += 1
                if 'F' in packet.flags: flow.fin_count += 1
                if 'P' in packet.flags: flow.psh_count += 1
                if 'U' in packet.flags: flow.urg_count += 1

            # DNS
            if packet.dns_query:
                flow.dns_query_count += 1
                if packet.dns_response_code and packet.dns_response_code != 0:
                    flow.dns_failure_count += 1

            # Packet size tracking
            pkt_size = packet.size
            if pkt_size > flow.max_pkt_size:
                flow.max_pkt_size = pkt_size
            if pkt_size < flow.min_pkt_size:
                flow.min_pkt_size = pkt_size

            # Packet size buckets (NF-UNSW-NB15-V2 aligned)
            if pkt_size <= 128:
                flow.pkts_up_to_128 += 1
            elif pkt_size <= 256:
                flow.pkts_128_to_256 += 1
            elif pkt_size <= 512:
                flow.pkts_256_to_512 += 1
            elif pkt_size <= 1024:
                flow.pkts_512_to_1024 += 1
            else:
                flow.pkts_1024_plus += 1

            # TTL tracking
            if packet.ttl is not None:
                if packet.ttl < flow.min_ttl:
                    flow.min_ttl = packet.ttl
                if packet.ttl > flow.max_ttl:
                    flow.max_ttl = packet.ttl

    def get_flows(self) -> List[NetworkFlow]:
        with self._lock:
            for flow in self.flows.values():
                flow.unique_dst_ports = len(getattr(flow, '_dst_ports', set()))
                flow.unique_dst_ips = len(getattr(flow, '_dst_ips', set()))

                if flow.duration > 0:
                    flow.packets_per_second = flow.packet_count / flow.duration
                    flow.bytes_per_second = flow.bytes_total / flow.duration

                if flow.syn_count > 0:
                    flow.connection_success_ratio = min(1.0, flow.ack_count / flow.syn_count)

                # Fix min_pkt_size sentinel if no packets seen
                if flow.min_pkt_size == 65535:
                    flow.min_pkt_size = 0

            return list(self.flows.values()) + self.completed_flows

    def get_source_stats(self, src_ip) -> dict:
        with self._lock:
            return self.source_stats.get(src_ip, {})

    def finalize(self):
        with self._lock:
            pass

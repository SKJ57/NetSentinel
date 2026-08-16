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
            'outbound_bytes': 0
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

        # DNS: count queries for the CLIENT (sender to port 53)
        if packet.dns_query and packet.dst_port == 53:
            src_stat['dns_query_count'] += 1
        # DNS failures: response FROM server (src_port=53) with non-zero rcode
        if packet.dns_response_code is not None and packet.dns_response_code != 0 and packet.src_port == 53:
            # Attribute failure to the DESTINATION (the original requester)
            dst_stat = self.source_stats[packet.dst_ip]
            if 'dns_failure_count' not in dst_stat:
                dst_stat['dns_failure_count'] = 0
            dst_stat['dns_failure_count'] += 1

        src_stat['outbound_bytes'] += packet.size

        
        if packet.src_port and packet.dst_port:
            endpoints = sorted([(packet.src_ip, packet.src_port), (packet.dst_ip, packet.dst_port)])
            key = (endpoints[0][0], endpoints[0][1], endpoints[1][0], endpoints[1][1], packet.protocol)
        else:
            endpoints = sorted([packet.src_ip, packet.dst_ip])
            key = (endpoints[0], endpoints[1], packet.protocol)
        
        if key not in self.flows:
            self.flows[key] = NetworkFlow(
                src_ip=packet.src_ip,
                dst_ip=packet.dst_ip,
                protocol=packet.protocol,
                start_time=packet.timestamp,
                end_time=packet.timestamp
            )
            # Record the initial dst_port to identify the service
            self.flows[key].dst_port = packet.dst_port
            
        flow = self.flows[key]
        flow.end_time = packet.timestamp
        flow.duration = (flow.end_time - flow.start_time).total_seconds()
        flow.packet_count += 1
        flow.bytes_total += packet.size
        
        if getattr(flow, '_dst_ports', None) is None:
            flow._dst_ports = set()
        if getattr(flow, '_dst_ips', None) is None:
            flow._dst_ips = set()
            
        if packet.dst_port is not None:
            flow._dst_ports.add(packet.dst_port)
        flow._dst_ips.add(packet.dst_ip)
        
        if packet.flags:
            if 'S' in packet.flags: flow.syn_count += 1
            if 'A' in packet.flags: flow.ack_count += 1
            if 'R' in packet.flags: flow.rst_count += 1
            if 'F' in packet.flags: flow.fin_count += 1
            
        if packet.dns_query:
            flow.dns_query_count += 1
            if packet.dns_response_code and packet.dns_response_code != 0:
                flow.dns_failure_count += 1

    def get_flows(self) -> List[NetworkFlow]:
        with self._lock:
            for flow in self.flows.values():
                if getattr(flow, '_dst_ports', None) is not None:
                    flow.unique_dst_ports = len(flow._dst_ports)
                if getattr(flow, '_dst_ips', None) is not None:
                    flow.unique_dst_ips = len(flow._dst_ips)

                if flow.duration > 0:
                    flow.packets_per_second = flow.packet_count / flow.duration
                    flow.bytes_per_second = flow.bytes_total / flow.duration

                if flow.syn_count > 0:
                    flow.connection_success_ratio = min(1.0, flow.ack_count / flow.syn_count)

            return list(self.flows.values()) + self.completed_flows

    def get_source_stats(self, src_ip) -> dict:
        with self._lock:
            return self.source_stats.get(src_ip, {})

    def finalize(self):
        with self._lock:
            pass

from datetime import datetime
from typing import Optional
import scapy.all as scapy
from backend.models import NetworkPacket

class PacketParser:
    def parse(self, scapy_packet) -> Optional[NetworkPacket]:
        if not scapy_packet.haslayer(scapy.IP):
            return None
            
        ip_layer = scapy_packet[scapy.IP]
        timestamp = datetime.fromtimestamp(float(scapy_packet.time))
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        size = len(scapy_packet)
        ttl = ip_layer.ttl
        
        src_port = None
        dst_port = None
        protocol = "Other"
        flags = None
        dns_query = None
        dns_response_code = None
        dns_query_type = None
        payload_size = 0
        
        if scapy_packet.haslayer(scapy.TCP):
            tcp_layer = scapy_packet[scapy.TCP]
            src_port = tcp_layer.sport
            dst_port = tcp_layer.dport
            protocol = "TCP"
            payload_size = len(tcp_layer.payload)
            flags_val = int(tcp_layer.flags)
            flag_str = ""
            if flags_val & 0x02: flag_str += "S"
            if flags_val & 0x10: flag_str += "A"
            if flags_val & 0x01: flag_str += "F"
            if flags_val & 0x04: flag_str += "R"
            if flags_val & 0x08: flag_str += "P"
            flags = flag_str if flag_str else "N"
            
        elif scapy_packet.haslayer(scapy.UDP):
            udp_layer = scapy_packet[scapy.UDP]
            src_port = udp_layer.sport
            dst_port = udp_layer.dport
            protocol = "UDP"
            payload_size = len(udp_layer.payload)
            
            if scapy_packet.haslayer(scapy.DNS):
                protocol = "DNS"
                dns = scapy_packet[scapy.DNS]
                if dns.qdcount > 0 and isinstance(dns.qd, scapy.DNSQR):
                    dns_query = dns.qd.qname.decode('utf-8', errors='ignore').rstrip('.')
                    dns_query_type = str(dns.qd.qtype)
                if dns.qr == 1:
                    dns_response_code = dns.rcode
                    
        elif scapy_packet.haslayer(scapy.ICMP):
            protocol = "ICMP"
            
        return NetworkPacket(
            timestamp=timestamp,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            size=size,
            flags=flags,
            ttl=ttl,
            dns_query=dns_query,
            dns_response_code=dns_response_code,
            dns_query_type=dns_query_type,
            payload_size=payload_size
        )

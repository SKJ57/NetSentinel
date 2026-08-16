from backend.models import NetworkFlow, FlowFeatures

class FeatureExtractor:
    def extract(self, flow: NetworkFlow) -> FlowFeatures:
        feature_names = [
            "duration", "packet_count", "bytes_total", 
            "packets_per_second", "bytes_per_second", 
            "unique_dst_ports", "unique_dst_ips", 
            "syn_count", "rst_count", "ack_count", "fin_count", 
            "connection_success_ratio", "dns_query_count", "dns_failure_count"
        ]
        
        feature_vector = [
            float(flow.duration),
            float(flow.packet_count),
            float(flow.bytes_total),
            float(flow.packets_per_second),
            float(flow.bytes_per_second),
            float(flow.unique_dst_ports),
            float(flow.unique_dst_ips),
            float(flow.syn_count),
            float(flow.rst_count),
            float(flow.ack_count),
            float(flow.fin_count),
            float(flow.connection_success_ratio),
            float(flow.dns_query_count),
            float(flow.dns_failure_count)
        ]
        
        return FlowFeatures(
            flow_id=flow.flow_id,
            feature_vector=feature_vector,
            feature_names=feature_names
        )

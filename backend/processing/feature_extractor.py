"""
NetSentinel — Feature Extractor
Extracts 22 features from NetworkFlow objects, aligned to NF-UNSW-NB15-V2
column names so the same feature set is used for training and inference.
"""

from backend.models import NetworkFlow, FlowFeatures

# Protocol → integer mapping (matches PROTOCOL field in NF-UNSW-NB15-V2)
_PROTO_MAP = {"TCP": 6, "UDP": 17, "ICMP": 1, "DNS": 17, "Other": 0}

# These must exactly match the column names used in train.py
FEATURE_NAMES = [
    "FLOW_DURATION_MILLISECONDS",
    "IN_BYTES",
    "OUT_BYTES",
    "IN_PKTS",
    "OUT_PKTS",
    "TCP_FLAGS",
    "CLIENT_TCP_FLAGS",
    "SERVER_TCP_FLAGS",
    "PROTOCOL",
    "L4_SRC_PORT",
    "L4_DST_PORT",
    "SRC_TO_DST_SECOND_BYTES",
    "DST_TO_SRC_SECOND_BYTES",
    "MIN_TTL",
    "MAX_TTL",
    "LONGEST_FLOW_PKT",
    "SHORTEST_FLOW_PKT",
    "NUM_PKTS_UP_TO_128_BYTES",
    "NUM_PKTS_128_TO_256_BYTES",
    "NUM_PKTS_256_TO_512_BYTES",
    "NUM_PKTS_512_TO_1024_BYTES",
    "NUM_PKTS_1024_TO_1514_BYTES",
]


class FeatureExtractor:
    def extract(self, flow: NetworkFlow) -> FlowFeatures:
        duration_ms = flow.duration * 1000.0

        # TCP flags as cumulative bitmask approximation
        # SYN=0x02, ACK=0x10, RST=0x04, FIN=0x01, PSH=0x08, URG=0x20
        tcp_flags = (
            (flow.syn_count > 0) * 0x02 |
            (flow.ack_count > 0) * 0x10 |
            (flow.rst_count > 0) * 0x04 |
            (flow.fin_count > 0) * 0x01 |
            (flow.psh_count > 0) * 0x08 |
            (flow.urg_count > 0) * 0x20
        )
        client_tcp_flags = (
            (flow.syn_count > 0) * 0x02 |
            (flow.ack_count > 0) * 0x10 |
            (flow.psh_count > 0) * 0x08
        )
        server_tcp_flags = (
            (flow.rst_count > 0) * 0x04 |
            (flow.fin_count > 0) * 0x01
        )

        # bytes/sec per direction
        src_to_dst_bps = flow.bytes_sent / max(flow.duration, 1e-6)
        dst_to_src_bps = flow.bytes_received / max(flow.duration, 1e-6)

        feature_vector = [
            float(duration_ms),
            float(flow.bytes_received),         # IN_BYTES (dst→src from flow src's perspective)
            float(flow.bytes_sent),              # OUT_BYTES
            float(flow.in_pkts),                 # IN_PKTS
            float(flow.out_pkts),                # OUT_PKTS
            float(tcp_flags),                    # TCP_FLAGS
            float(client_tcp_flags),             # CLIENT_TCP_FLAGS
            float(server_tcp_flags),             # SERVER_TCP_FLAGS
            float(_PROTO_MAP.get(flow.protocol, 0)),  # PROTOCOL
            float(flow.src_port or 0),           # L4_SRC_PORT
            float(flow.dst_port or 0),           # L4_DST_PORT
            float(src_to_dst_bps),               # SRC_TO_DST_SECOND_BYTES
            float(dst_to_src_bps),               # DST_TO_SRC_SECOND_BYTES
            float(flow.min_ttl if flow.min_ttl < 255 else 0),  # MIN_TTL
            float(flow.max_ttl),                 # MAX_TTL
            float(flow.max_pkt_size),            # LONGEST_FLOW_PKT
            float(flow.min_pkt_size),            # SHORTEST_FLOW_PKT
            float(flow.pkts_up_to_128),          # NUM_PKTS_UP_TO_128_BYTES
            float(flow.pkts_128_to_256),         # NUM_PKTS_128_TO_256_BYTES
            float(flow.pkts_256_to_512),         # NUM_PKTS_256_TO_512_BYTES
            float(flow.pkts_512_to_1024),        # NUM_PKTS_512_TO_1024_BYTES
            float(flow.pkts_1024_plus),          # NUM_PKTS_1024_TO_1514_BYTES
        ]

        return FlowFeatures(
            flow_id=flow.flow_id,
            feature_vector=feature_vector,
            feature_names=FEATURE_NAMES,
        )

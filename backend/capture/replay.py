import time
from backend.capture.base import PacketSource
import scapy.all as scapy
from backend.capture.parser import PacketParser
import os

class PCAPReplay(PacketSource):
    def __init__(self, pcap_path, speed_multiplier=1.0):
        super().__init__()
        self.pcap_path = pcap_path
        self.speed_multiplier = speed_multiplier
        self.is_running = False
        self.parser = PacketParser()

    def start(self):
        if not os.path.exists(self.pcap_path):
            print(f"Error: PCAP file {self.pcap_path} not found.")
            return

        self.is_running = True
        try:
            packets = scapy.rdpcap(self.pcap_path)
            
            if not packets:
                return
                
            first_packet_time = float(packets[0].time)
            start_time = time.time()
            
            for scapy_packet in packets:
                if not self.is_running:
                    break
                    
                packet = self.parser.parse(scapy_packet)
                if packet:
                    if self.speed_multiplier > 0:
                        packet_time = float(scapy_packet.time)
                        time_diff = packet_time - first_packet_time
                        target_time = start_time + (time_diff / self.speed_multiplier)
                        sleep_time = target_time - time.time()
                        if sleep_time > 0:
                            time.sleep(sleep_time)

                    self._notify_raw_callbacks(scapy_packet)
                    self._notify_callbacks(packet)
        except Exception as e:
            print(f"Error reading PCAP: {e}")

    def stop(self):
        self.is_running = False

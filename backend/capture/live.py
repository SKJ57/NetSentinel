import threading
from backend.capture.base import PacketSource
import scapy.all as scapy
from backend.capture.parser import PacketParser

class LiveCapture(PacketSource):
    def __init__(self, interface=None, bpf_filter=None):
        super().__init__()
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.is_running = False
        self.parser = PacketParser()
        self.thread = None

    def _process_packet(self, scapy_packet):
        self._notify_raw_callbacks(scapy_packet)
        packet = self.parser.parse(scapy_packet)
        if packet:
            self._notify_callbacks(packet)

    def _sniff(self):
        scapy.sniff(
            iface=self.interface,
            filter=self.bpf_filter,
            prn=self._process_packet,
            store=False,
            stop_filter=lambda x: not self.is_running
        )

    def start(self):
        self.is_running = True
        self.thread = threading.Thread(target=self._sniff, daemon=True)
        self.thread.start()

    def stop(self):
        self.is_running = False
        if self.thread:
            self.thread.join(timeout=2)

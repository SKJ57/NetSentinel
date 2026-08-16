from abc import ABC, abstractmethod
from typing import Callable
from backend.models import NetworkPacket

class PacketSource(ABC):
    def __init__(self):
        self.callbacks = []
        self.raw_callbacks = []  # for raw Scapy packet export

    def on_packet(self, callback: Callable[[NetworkPacket], None]):
        self.callbacks.append(callback)

    def on_raw_packet(self, callback: Callable):
        """Register a callback that receives the raw Scapy packet object."""
        self.raw_callbacks.append(callback)

    def _notify_callbacks(self, packet: NetworkPacket):
        for callback in self.callbacks:
            callback(packet)

    def _notify_raw_callbacks(self, scapy_packet):
        for callback in self.raw_callbacks:
            callback(scapy_packet)

    @abstractmethod
    def start(self):
        pass

    @abstractmethod
    def stop(self):
        pass

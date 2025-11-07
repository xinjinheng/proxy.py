# -*- coding: utf-8 -*-
"""
    proxy.py
    ~~~~~~~~
    ⚡⚡⚡ Fast, Lightweight, Pluggable, TLS interception capable proxy server focused on
    Network monitoring, controls & Application development, testing, debugging.

    :copyright: (c) 2013-present by Abhinav Singh and contributors.
    :license: BSD, see LICENSE for more details.
"""

import enum
import threading
import time
from typing import Dict, Any, List, Optional, Tuple
from .link_monitor import LinkMonitor, LinkQuality


class PacketPriority(enum.Enum):
    """Packet priority levels."""
    HIGH = 0    # Real-time data (I frames, voice)
    MEDIUM = 1  # Interactive data (P frames, video)
    LOW = 2     # Bulk data (file downloads)


class PacketSplitter:
    """Split data into packets and assign to appropriate links."""

    def __init__(self, link_monitor: LinkMonitor, mtu: int = 1500):
        self.link_monitor = link_monitor
        self.mtu = mtu  # Maximum Transmission Unit
        self.packet_id = 0
        self.lock = threading.Lock()

    def split_data(self, data: bytes, priority: PacketPriority = PacketPriority.MEDIUM) -> List[Dict[str, Any]]:
        """Split data into packets and assign to links based on quality and priority."""
        packets = []
        data_len = len(data)
        offset = 0

        # Get available links sorted by quality
        links = self._get_sorted_links(priority)
        if not links:
            return packets

        # Split data into packets
        while offset < data_len:
            packet_size = min(self.mtu - 40, data_len - offset)  # Subtract 40 bytes for IP+TCP headers
            packet_data = data[offset:offset+packet_size]
            
            # Assign packet to best available link
            link_id = self._select_link(links, priority)
            if link_id:
                with self.lock:
                    self.packet_id += 1
                    packet = {
                        'packet_id': self.packet_id,
                        'offset': offset,
                        'total_length': data_len,
                        'priority': priority.name,
                        'link_id': link_id,
                        'data': packet_data,
                        'timestamp': time.time(),
                        'sequence_number': self.packet_id
                    }
                    packets.append(packet)
            
            offset += packet_size

        return packets

    def _get_sorted_links(self, priority: PacketPriority) -> List[str]:
        """Get links sorted by quality based on packet priority."""
        links = self.link_monitor.get_all_links()
        
        # Filter out down links
        available_links = [link_id for link_id, link_data in links.items() if link_data['quality'] != LinkQuality.DOWN]
        if not available_links:
            return []

        # Sort links based on priority
        if priority == PacketPriority.HIGH:
            # For high priority, prioritize low RTT and jitter
            return sorted(available_links, key=lambda link_id: (links[link_id]['rtt'], links[link_id]['jitter']))
        elif priority == PacketPriority.MEDIUM:
            # For medium priority, balance RTT and bandwidth
            return sorted(available_links, key=lambda link_id: (links[link_id]['rtt'] / links[link_id]['bandwidth']))
        else:
            # For low priority, prioritize bandwidth
            return sorted(available_links, key=lambda link_id: links[link_id]['bandwidth'], reverse=True)

    def _select_link(self, links: List[str], priority: PacketPriority) -> Optional[str]:
        """Select the best link for the packet."""
        if not links:
            return None

        # Simple round-robin for demonstration, but should be more intelligent
        return links[0]

    def get_mtu(self) -> int:
        """Get current MTU setting."""
        return self.mtu

    def set_mtu(self, mtu: int):
        """Set MTU."""
        self.mtu = mtu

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
import random
from typing import Dict, Any, Optional


class LinkQuality(enum.Enum):
    """Link quality levels."""
    EXCELLENT = 0
    GOOD = 1
    FAIR = 2
    POOR = 3
    DOWN = 4


class LinkMonitor:
    """Monitor link quality for multiple network interfaces."""

    def __init__(self, check_interval: float = 0.1):
        self.check_interval = check_interval
        self.links: Dict[str, Dict[str, Any]] = {}  # link_id -> {quality, rtt, loss_rate, bandwidth, jitter}
        self.lock = threading.Lock()
        self.is_running = False
        self.monitor_thread: threading.Thread = None

    def start(self):
        """Start link monitoring."""
        if not self.is_running:
            self.is_running = True
            self.monitor_thread = threading.Thread(target=self._monitor_loop)
            self.monitor_thread.daemon = True
            self.monitor_thread.start()

    def stop(self):
        """Stop link monitoring."""
        self.is_running = False
        if self.monitor_thread:
            self.monitor_thread.join()

    def add_link(self, link_id: str, interface: str):
        """Add a link to monitor."""
        with self.lock:
            self.links[link_id] = {
                'interface': interface,
                'quality': LinkQuality.GOOD,
                'rtt': 50.0,  # ms
                'loss_rate': 0.01,  # 1%
                'bandwidth': 10.0,  # Mbps
                'jitter': 10.0,  # ms
                'last_check': time.time()
            }

    def remove_link(self, link_id: str):
        """Remove a link from monitoring."""
        with self.lock:
            self.links.pop(link_id, None)

    def get_link_quality(self, link_id: str) -> Optional[Dict[str, Any]]:
        """Get current quality metrics for a link."""
        with self.lock:
            return self.links.get(link_id)

    def get_all_links(self) -> Dict[str, Dict[str, Any]]:
        """Get quality metrics for all links."""
        with self.lock:
            return self.links.copy()

    def _monitor_loop(self):
        """Periodic link quality checking loop."""
        while self.is_running:
            time.sleep(self.check_interval)
            with self.lock:
                for link_id, link_data in list(self.links.items()):
                    # Mock link quality checks
                    metrics = self._check_link_quality(link_id, link_data['interface'])
                    self._update_link_quality(link_id, metrics)

    def _check_link_quality(self, link_id: str, interface: str) -> Dict[str, Any]:
        """Check link quality metrics.
        
        In real implementation, this would use ICMP pings, TCP probes, or other network monitoring techniques.
        """
        # Mock implementation for demonstration
        return {
            'rtt': random.uniform(10, 200),  # 10-200 ms
            'loss_rate': random.uniform(0, 0.1),  # 0-10%
            'bandwidth': random.uniform(1, 100),  # 1-100 Mbps
            'jitter': random.uniform(0, 50)  # 0-50 ms
        }

    def _update_link_quality(self, link_id: str, metrics: Dict[str, Any]):
        """Update link quality based on metrics."""
        rtt = metrics['rtt']
        loss_rate = metrics['loss_rate']
        bandwidth = metrics['bandwidth']
        jitter = metrics['jitter']

        # Determine link quality
        if loss_rate > 0.2 or rtt > 500:
            quality = LinkQuality.DOWN
        elif loss_rate > 0.1 or rtt > 200 or jitter > 100:
            quality = LinkQuality.POOR
        elif loss_rate > 0.05 or rtt > 100 or jitter > 50:
            quality = LinkQuality.FAIR
        elif loss_rate > 0.01 or rtt > 50:
            quality = LinkQuality.GOOD
        else:
            quality = LinkQuality.EXCELLENT

        with self.lock:
            if link_id in self.links:
                self.links[link_id].update({
                    'quality': quality,
                    'rtt': rtt,
                    'loss_rate': loss_rate,
                    'bandwidth': bandwidth,
                    'jitter': jitter,
                    'last_check': time.time()
                })

# -*- coding: utf-8 -*-
"""
    proxy.py
    ~~~~~~~~
    ⚡⚡⚡ Fast, Lightweight, Pluggable, TLS interception capable proxy server focused on
    Network monitoring, controls & Application development, testing, debugging.

    :copyright: (c) 2013-present by Abhinav Singh and contributors.
    :license: BSD, see LICENSE for more details.
"""

import time
import threading
from typing import Dict, List, Tuple


class BandwidthMonitor:
    """Real-time bandwidth monitoring with 10ms precision."""

    def __init__(self, sample_interval_ms: int = 10):
        self.sample_interval_ms = sample_interval_ms
        self.bytes_sent: Dict[int, int] = {}
        self.bytes_received: Dict[int, int] = {}
        self.timestamps: List[float] = []
        self.lock = threading.Lock()
        self.is_running = False
        self.monitor_thread: threading.Thread = None

    def start(self):
        """Start the bandwidth monitor."""
        if not self.is_running:
            self.is_running = True
            self.monitor_thread = threading.Thread(target=self._monitor_loop)
            self.monitor_thread.daemon = True
            self.monitor_thread.start()

    def stop(self):
        """Stop the bandwidth monitor."""
        self.is_running = False
        if self.monitor_thread:
            self.monitor_thread.join()

    def _monitor_loop(self):
        """Internal monitoring loop."""
        while self.is_running:
            timestamp = time.time()
            with self.lock:
                # Keep only the last 100 samples (1 second of data)
                if len(self.timestamps) > 100:
                    old_ts = self.timestamps.pop(0)
                    self.bytes_sent.pop(old_ts, None)
                    self.bytes_received.pop(old_ts, None)
                self.timestamps.append(timestamp)
                self.bytes_sent[timestamp] = 0
                self.bytes_received[timestamp] = 0
            time.sleep(self.sample_interval_ms / 1000.0)

    def update_bytes_sent(self, bytes_count: int):
        """Update bytes sent count."""
        with self.lock:
            if self.timestamps:
                latest_ts = self.timestamps[-1]
                self.bytes_sent[latest_ts] += bytes_count

    def update_bytes_received(self, bytes_count: int):
        """Update bytes received count."""
        with self.lock:
            if self.timestamps:
                latest_ts = self.timestamps[-1]
                self.bytes_received[latest_ts] += bytes_count

    def get_current_bandwidth(self) -> Tuple[float, float]:
        """Get current bandwidth in KB/s."""
        with self.lock:
            if len(self.timestamps) < 2:
                return 0.0, 0.0
            
            # Calculate total bytes in the last second
            end_time = time.time()
            start_time = end_time - 1.0
            
            total_sent = 0
            total_received = 0
            count = 0
            
            for ts in self.timestamps:
                if ts >= start_time:
                    total_sent += self.bytes_sent.get(ts, 0)
                    total_received += self.bytes_received.get(ts, 0)
                    count += 1
            
            if count == 0:
                return 0.0, 0.0
            
            # Convert to KB/s
            sent_kbps = (total_sent / 1024.0) / (end_time - start_time)
            received_kbps = (total_received / 1024.0) / (end_time - start_time)
            
            return sent_kbps, received_kbps

    def is_congested(self, threshold_kbps: float) -> bool:
        """Check if network is congested."""
        sent_kbps, _ = self.get_current_bandwidth()
        return sent_kbps >= threshold_kbps

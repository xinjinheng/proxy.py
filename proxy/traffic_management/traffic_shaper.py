# -*- coding: utf-8 -*-
"""
    proxy.py
    ~~~~~~~~
    ⚡⚡⚡ Fast, Lightweight, Pluggable, TLS interception capable proxy server focused on
    Network monitoring, controls & Application development, testing, debugging.

    :copyright: (c) 2013-present by Abhinav Singh and contributors.
    :license: BSD, see LICENSE for more details.
"""

import threading
import time
from typing import Dict, List, Optional
from .token_bucket import TokenBucket, LeakyBucket
from .priority_scheduler import PriorityScheduler
from .bandwidth_monitor import BandwidthMonitor
from .flow_classifier import ApplicationType


class TrafficShaper:
    """Dynamic traffic shaping with per-flow rate limiting."""

    def __init__(self, bandwidth_monitor: BandwidthMonitor, priority_scheduler: PriorityScheduler):
        self.bandwidth_monitor = bandwidth_monitor
        self.priority_scheduler = priority_scheduler
        self.flow_buckets: Dict[str, TokenBucket] = {}
        self.global_leaky_bucket = LeakyBucket(rate=1024.0 * 1024, capacity=10 * 1024 * 1024)  # 1MB/s global rate
        self.lock = threading.Lock()
        self.is_running = False
        self.shaper_thread: threading.Thread = None
        self.evaluation_interval = 0.5  # 500ms evaluation interval

    def start(self):
        """Start the traffic shaper."""
        if not self.is_running:
            self.is_running = True
            self.shaper_thread = threading.Thread(target=self._shaper_loop)
            self.shaper_thread.daemon = True
            self.shaper_thread.start()

    def stop(self):
        """Stop the traffic shaper."""
        self.is_running = False
        if self.shaper_thread:
            self.shaper_thread.join()

    def add_flow(self, flow_id: str, app_type: ApplicationType, initial_rate_kbps: float = 100.0):
        """Add a new flow to be shaped."""
        with self.lock:
            if flow_id not in self.flow_buckets:
                # Use different burst sizes based on application type
                if app_type == ApplicationType.REAL_TIME_COMMUNICATION:
                    burst = int(initial_rate_kbps * 0.1)  # 100ms burst
                elif app_type == ApplicationType.VIDEO:
                    burst = int(initial_rate_kbps * 0.5)  # 500ms burst
                else:
                    burst = int(initial_rate_kbps * 2)  # 2s burst
                
                self.flow_buckets[flow_id] = TokenBucket(
                    rate=initial_rate_kbps * 1024 / 8,  # Convert to bytes per second
                    burst=burst * 1024 / 8  # Convert to bytes
                )

    def remove_flow(self, flow_id: str):
        """Remove a flow from shaping."""
        with self.lock:
            self.flow_buckets.pop(flow_id, None)

    def shape_packet(self, flow_id: str, data: memoryview) -> Optional[memoryview]:
        """Shape a packet based on flow rate limits and global policies."""
        with self.lock:
            if flow_id not in self.flow_buckets:
                return data  # No shaping for unknown flows

            bucket = self.flow_buckets[flow_id]
            bytes_needed = len(data)

            # Check global leaky bucket first
            global_wait = self.global_leaky_bucket.add(bytes_needed)
            if global_wait > 0:
                # Global rate limit exceeded, wait or drop
                time.sleep(min(global_wait, 0.1))  # Wait up to 100ms
                return None

            # Check per-flow token bucket
            tokens_granted = bucket.get_tokens(bytes_needed)
            if tokens_granted < bytes_needed:
                # Not enough tokens, wait or drop
                wait_time = bucket.get_wait_time(bytes_needed)
                time.sleep(min(wait_time, 0.1))  # Wait up to 100ms
                return None

            # Update bandwidth monitor
            self.bandwidth_monitor.update_bytes_sent(bytes_needed)

            return data

    def _shaper_loop(self):
        """Periodically re-evaluate and adjust rates."""
        while self.is_running:
            time.sleep(self.evaluation_interval)
            
            # Get current bandwidth usage
            sent_kbps, _ = self.bandwidth_monitor.get_current_bandwidth()
            
            with self.lock:
                # Adjust rates based on congestion
                if self.bandwidth_monitor.is_congested(1024.0):  # 1MB/s threshold
                    # Reduce rates for non-real-time flows
                    for flow_id, bucket in self.flow_buckets.items():
                        # For simplicity, we're not tracking app type per bucket
                        # In a real implementation, we'd need to track this
                        new_rate = bucket.rate * 0.9  # Reduce by 10%
                        bucket.set_rate(max(new_rate, 10 * 1024 / 8))  # Minimum 10KB/s
                else:
                    # Increase rates if there's available bandwidth
                    for flow_id, bucket in self.flow_buckets.items():
                        new_rate = bucket.rate * 1.1  # Increase by 10%
                        bucket.set_rate(min(new_rate, 1000 * 1024 / 8))  # Maximum 1000KB/s

    def set_flow_rate(self, flow_id: str, rate_kbps: float):
        """Set the rate limit for a specific flow."""
        with self.lock:
            if flow_id in self.flow_buckets:
                bucket = self.flow_buckets[flow_id]
                bucket.set_rate(rate_kbps * 1024 / 8)  # Convert to bytes per second

    def get_flow_rate(self, flow_id: str) -> Optional[float]:
        """Get the current rate limit for a flow in KB/s."""
        with self.lock:
            if flow_id in self.flow_buckets:
                bucket = self.flow_buckets[flow_id]
                return bucket.rate * 8 / 1024  # Convert to KB/s
            return None

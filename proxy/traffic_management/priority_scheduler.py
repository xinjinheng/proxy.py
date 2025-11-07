# -*- coding: utf-8 -*-
"""
    proxy.py
    ~~~~~~~~
    ⚡⚡⚡ Fast, Lightweight, Pluggable, TLS interception capable proxy server focused on
    Network monitoring, controls & Application development, testing, debugging.

    :copyright: (c) 2013-present by Abhinav Singh and contributors.
    :license: BSD, see LICENSE for more details.
"""

import heapq
import threading
import time
from typing import Dict, List, Tuple, Optional
from .flow_classifier import ApplicationType, SLATag
from .bandwidth_monitor import BandwidthMonitor


class PriorityLevel(enum.Enum):
    """Priority levels for traffic scheduling."""
    HIGH = 0
    MEDIUM = 1
    LOW = 2


class ScheduledPacket:
    """Packet with scheduling information."""

    def __init__(self, data: memoryview, priority: int, flow_id: str, timestamp: float):
        self.data = data
        self.priority = priority
        self.flow_id = flow_id
        self.timestamp = timestamp

    def __lt__(self, other):
        # Lower priority number means higher priority
        return (self.priority, self.timestamp) < (other.priority, other.timestamp)


class PriorityScheduler:
    """Dynamic priority scheduler with weighted priority calculation."""

    def __init__(self, bandwidth_monitor: BandwidthMonitor):
        self.bandwidth_monitor = bandwidth_monitor
        self.priority_queue = []
        self.flow_priorities: Dict[str, int] = {}
        self.lock = threading.Lock()
        self.is_running = False
        self.scheduler_thread: threading.Thread = None
        self.congestion_threshold = 1024.0  # 1MB/s default congestion threshold

        # Priority weights (sum to 1.0)
        self.weights = {
            'user_level': 0.3,
            'application_type': 0.5,
            'sla_tag': 0.2
        }

    def start(self):
        """Start the scheduler."""
        if not self.is_running:
            self.is_running = True
            self.scheduler_thread = threading.Thread(target=self._scheduler_loop)
            self.scheduler_thread.daemon = True
            self.scheduler_thread.start()

    def stop(self):
        """Stop the scheduler."""
        self.is_running = False
        if self.scheduler_thread:
            self.scheduler_thread.join()

    def calculate_priority(self, user_level: int, app_type: ApplicationType, sla_tag: SLATag) -> int:
        """Calculate priority based on weighted factors.
        
        Args:
            user_level: User level (0-10, higher = better)
            app_type: Application type
            sla_tag: SLA tag
            
        Returns:
            Priority value (0-100, lower = higher priority)
        """
        # Map application type to priority score (0-10)
        app_scores = {
            ApplicationType.REAL_TIME_COMMUNICATION: 10,
            ApplicationType.VIDEO: 8,
            ApplicationType.TEXT: 6,
            ApplicationType.FILE_DOWNLOAD: 4,
            ApplicationType.OTHER: 5,
            ApplicationType.UNKNOWN: 3
        }
        
        # Map SLA tag to priority score (0-10)
        sla_scores = {
            SLATag.GOLD: 10,
            SLATag.SILVER: 7,
            SLATag.BRONZE: 4
        }
        
        # Normalize scores to 0-1 range
        user_score = user_level / 10.0
        app_score = app_scores[app_type] / 10.0
        sla_score = sla_scores[sla_tag] / 10.0
        
        # Calculate weighted sum
        weighted_sum = (user_score * self.weights['user_level'] +
                       app_score * self.weights['application_type'] +
                       sla_score * self.weights['sla_tag'])
        
        # Convert to priority (0-100, lower = higher priority)
        priority = int((1.0 - weighted_sum) * 100)
        return max(0, min(100, priority))

    def schedule_packet(self, data: memoryview, flow_id: str, user_level: int = 5, 
                       app_type: ApplicationType = ApplicationType.UNKNOWN, 
                       sla_tag: SLATag = SLATag.BRONZE) -> None:
        """Schedule a packet for transmission."""
        # Adjust priority dynamically based on congestion
        priority = self.calculate_priority(user_level, app_type, sla_tag)
        
        # Check for congestion
        if self.bandwidth_monitor.is_congested(self.congestion_threshold):
            # Boost real-time communication priority during congestion
            if app_type == ApplicationType.REAL_TIME_COMMUNICATION:
                priority = max(0, priority - 20)
            # Lower file download priority during congestion
            elif app_type == ApplicationType.FILE_DOWNLOAD:
                priority = min(100, priority + 20)
        
        with self.lock:
            heapq.heappush(self.priority_queue, ScheduledPacket(
                data=data,
                priority=priority,
                flow_id=flow_id,
                timestamp=time.time()
            ))
            self.flow_priorities[flow_id] = priority

    def get_next_packet(self) -> Optional[memoryview]:
        """Get the next packet to transmit based on priority."""
        with self.lock:
            if not self.priority_queue:
                return None
            packet = heapq.heappop(self.priority_queue)
            return packet.data

    def _scheduler_loop(self):
        """Internal scheduler loop (for future enhancements)."""
        while self.is_running:
            # Periodically re-evaluate priorities (every 500ms)
            time.sleep(0.5)
            with self.lock:
                # Re-evaluate all queued packets' priorities
                new_queue = []
                while self.priority_queue:
                    packet = heapq.heappop(self.priority_queue)
                    # For simplicity, we're not re-evaluating here
                    # In a real implementation, we'd need to track flow metadata
                    heapq.heappush(new_queue, packet)
                self.priority_queue = new_queue

    def get_flow_priority(self, flow_id: str) -> Optional[int]:
        """Get the current priority for a flow."""
        return self.flow_priorities.get(flow_id)

    def set_congestion_threshold(self, threshold: float):
        """Set the congestion threshold in KB/s."""
        self.congestion_threshold = threshold

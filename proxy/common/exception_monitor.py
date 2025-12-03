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
import logging
from collections import defaultdict, deque
from typing import Dict, Any, Optional, Deque

logger = logging.getLogger(__name__)


class ExceptionMonitor:
    """Monitors exceptions and triggers alerts when thresholds are exceeded."""

    def __init__(self, alert_threshold: int = 100, time_window: int = 60):
        """Initialize exception monitor.

        Args:
            alert_threshold: Number of exceptions within time window to trigger alert
            time_window: Time window in seconds for calculating exception rate
        """
        self.alert_threshold = alert_threshold
        self.time_window = time_window
        self.exception_counts: Dict[str, int] = defaultdict(int)
        self.exception_timestamps: Dict[str, Deque[float]] = defaultdict(deque)
        self.last_alert_time: Dict[str, float] = {}
        self.alert_cooldown = 300  # 5 minutes cooldown between alerts for same exception type

    def record_exception(self, exception_type: str, context: Optional[Dict[str, Any]] = None):
        """Record an exception occurrence.

        Args:
            exception_type: Type of exception (e.g., "ConnectionTimeout", "SSLError")
            context: Additional context information (e.g., client IP, request URL)
        """
        current_time = time.time()
        
        # Record exception count and timestamp
        self.exception_counts[exception_type] += 1
        self.exception_timestamps[exception_type].append(current_time)
        
        # Remove timestamps outside the time window
        cutoff_time = current_time - self.time_window
        while (self.exception_timestamps[exception_type] and 
               self.exception_timestamps[exception_type][0] < cutoff_time):
            self.exception_timestamps[exception_type].popleft()
        
        # Check if we need to trigger an alert
        self._check_and_trigger_alert(exception_type, context)

    def _check_and_trigger_alert(self, exception_type: str, context: Optional[Dict[str, Any]] = None):
        """Check if exception rate exceeds threshold and trigger alert if needed."""
        current_time = time.time()
        
        # Calculate current exception rate
        exception_count = len(self.exception_timestamps[exception_type])
        
        # Check if we've exceeded the threshold
        if exception_count >= self.alert_threshold:
            # Check if we're in cooldown period
            last_alert = self.last_alert_time.get(exception_type, 0)
            if current_time - last_alert >= self.alert_cooldown:
                # Prepare context string
                context_str = f" Context: {context}" if context else ""
                
                # Trigger alert
                logger.critical(
                    f"EXCEPTION ALERT: {exception_type} occurred {exception_count} times in the last {self.time_window} seconds!{context_str}"
                )
                
                self.last_alert_time[exception_type] = current_time

    def get_exception_stats(self) -> Dict[str, Any]:
        """Get current exception statistics.

        Returns:
            Dictionary containing exception counts and rates
        """
        current_time = time.time()
        stats = {
            'total_exceptions': sum(self.exception_counts.values()),
            'exception_types': {},
            'top_exceptions': []
        }
        
        for exception_type, timestamps in self.exception_timestamps.items():
            # Calculate current rate
            cutoff_time = current_time - self.time_window
            recent_count = sum(1 for t in timestamps if t >= cutoff_time)
            
            stats['exception_types'][exception_type] = {
                'total_count': self.exception_counts[exception_type],
                'recent_count': recent_count,
                'rate_per_minute': (recent_count / self.time_window) * 60 if self.time_window > 0 else 0
            }
        
        # Sort exceptions by recent count
        sorted_exceptions = sorted(
            stats['exception_types'].items(),
            key=lambda x: x[1]['recent_count'],
            reverse=True
        )
        stats['top_exceptions'] = sorted_exceptions[:5]
        
        return stats

    def reset(self):
        """Reset all exception statistics."""
        self.exception_counts.clear()
        self.exception_timestamps.clear()
        self.last_alert_time.clear()


# Global exception monitor instance
global_exception_monitor = ExceptionMonitor()


def record_exception(exception_type: str, context: Optional[Dict[str, Any]] = None):
    """Convenience function to record an exception using the global monitor."""
    global_exception_monitor.record_exception(exception_type, context)


def get_exception_stats() -> Dict[str, Any]:
    """Convenience function to get exception statistics from the global monitor."""
    return global_exception_monitor.get_exception_stats()


def configure_exception_monitor(alert_threshold: int, time_window: int = 60):
    """Configure the global exception monitor."""
    global global_exception_monitor
    global_exception_monitor.alert_threshold = alert_threshold
    global_exception_monitor.time_window = time_window

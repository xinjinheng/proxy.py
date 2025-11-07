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


class TokenBucket:
    """Token bucket algorithm for traffic shaping."""

    def __init__(self, rate: float, burst: int):
        """Initialize token bucket.
        
        Args:
            rate: Token generation rate in tokens per second
            burst: Maximum burst size in tokens
        """
        self.rate = rate
        self.burst = burst
        self.tokens = burst
        self.last_refill_time = time.time()

    def set_rate(self, new_rate: float):
        """Update the token generation rate."""
        self.rate = new_rate

    def get_tokens(self, tokens_needed: int) -> int:
        """Get available tokens, refilling bucket first."""
        self._refill()
        tokens_granted = min(tokens_needed, self.tokens)
        self.tokens -= tokens_granted
        return tokens_granted

    def _refill(self):
        """Refill the token bucket based on elapsed time."""
        now = time.time()
        time_elapsed = now - self.last_refill_time
        
        if time_elapsed <= 0:
            return
        
        tokens_to_add = time_elapsed * self.rate
        self.tokens = min(self.burst, self.tokens + tokens_to_add)
        self.last_refill_time = now

    def get_wait_time(self, tokens_needed: int) -> float:
        """Calculate wait time in seconds for the requested tokens."""
        self._refill()
        
        if self.tokens >= tokens_needed:
            return 0.0
        
        tokens_shortage = tokens_needed - self.tokens
        wait_time = tokens_shortage / self.rate
        return wait_time

    def is_available(self, tokens_needed: int) -> bool:
        """Check if requested tokens are available."""
        self._refill()
        return self.tokens >= tokens_needed


class LeakyBucket:
    """Leaky bucket algorithm for traffic shaping."""

    def __init__(self, rate: float, capacity: int):
        """Initialize leaky bucket.
        
        Args:
            rate: Leak rate in bytes per second
            capacity: Bucket capacity in bytes
        """
        self.rate = rate
        self.capacity = capacity
        self.current_volume = 0
        self.last_leak_time = time.time()

    def add(self, bytes_count: int) -> float:
        """Add bytes to the bucket, return wait time in seconds."""
        self._leak()
        
        if bytes_count > self.capacity:
            return float('inf')  # Cannot handle this large a burst
        
        if bytes_count + self.current_volume <= self.capacity:
            self.current_volume += bytes_count
            return 0.0
        
        # Need to wait for bucket to leak
        excess = bytes_count + self.current_volume - self.capacity
        wait_time = excess / self.rate
        return wait_time

    def _leak(self):
        """Leak bytes from the bucket based on elapsed time."""
        now = time.time()
        time_elapsed = now - self.last_leak_time
        
        if time_elapsed <= 0:
            return
        
        bytes_leaked = time_elapsed * self.rate
        self.current_volume = max(0, self.current_volume - bytes_leaked)
        self.last_leak_time = now

    def set_rate(self, new_rate: float):
        """Update the leak rate."""
        self.rate = new_rate

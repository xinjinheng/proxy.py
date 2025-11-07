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
import random
from typing import Dict, Optional
from .node import ClusterNode


class NodeHealthMonitor:
    """Node health monitoring with weighted health score calculation."""

    def __init__(self, check_interval: float = 1.0):
        self.check_interval = check_interval
        self.nodes: Dict[str, ClusterNode] = {}  # node_id -> ClusterNode
        self.lock = threading.Lock()
        self.is_running = False
        self.monitor_thread: threading.Thread = None

    def start(self):
        """Start the health monitoring loop."""
        if not self.is_running:
            self.is_running = True
            self.monitor_thread = threading.Thread(target=self._monitor_loop)
            self.monitor_thread.daemon = True
            self.monitor_thread.start()

    def stop(self):
        """Stop the health monitoring loop."""
        self.is_running = False
        if self.monitor_thread:
            self.monitor_thread.join()

    def add_node(self, node: ClusterNode):
        """Add a node to monitor."""
        with self.lock:
            self.nodes[node.node_id] = node

    def remove_node(self, node_id: str):
        """Remove a node from monitoring."""
        with self.lock:
            self.nodes.pop(node_id, None)

    def get_node_health(self, node_id: str) -> Optional[float]:
        """Get the health score for a node."""
        with self.lock:
            node = self.nodes.get(node_id)
            return node.health_score if node else None

    def get_all_nodes(self) -> Dict[str, ClusterNode]:
        """Get all monitored nodes."""
        with self.lock:
            return self.nodes.copy()

    def _monitor_loop(self):
        """Periodic health checking loop."""
        while self.is_running:
            time.sleep(self.check_interval)
            with self.lock:
                for node in list(self.nodes.values()):
                    if node.is_alive():
                        metrics = self._check_node_health(node)
                        health_score = self._calculate_health_score(metrics)
                        node.update_health(health_score)
                        node.update_heartbeat(time.time())

    def _check_node_health(self, node: ClusterNode) -> Dict[str, float]:
        """Check node health metrics.
        
        In real implementation, this would use inter-node communication
        to get actual CPU/memory usage, response delay, error rate.
        """
        # Mock implementation for demonstration
        return {
            'cpu_usage': random.uniform(0, 100),  # 0-100%, lower is better
            'memory_usage': random.uniform(0, 100),  # 0-100%, lower is better
            'response_delay': random.uniform(0, 1000),  # 0-1000ms, lower is better
            'error_rate': random.uniform(0, 100)  # 0-100%, lower is better
        }

    def _calculate_health_score(self, metrics: Dict[str, float]) -> float:
        """Calculate weighted health score.
        
        Weights:
        - CPU usage: 0.2
        - Memory usage: 0.2
        - Response delay: 0.3
        - Error rate: 0.3
        
        Score ranges from 0 (worst) to 100 (best).
        """
        # Normalize each metric to 0-100 scale (higher = better)
        cpu_score = 100 - metrics['cpu_usage']
        memory_score = 100 - metrics['memory_usage']
        # Response delay: 0ms = 100, 1000ms = 0
        delay_score = max(0.0, 100.0 - (metrics['response_delay'] / 10.0))
        # Error rate: 0% = 100, 100% = 0
        error_score = 100.0 - metrics['error_rate']

        # Calculate weighted sum
        health_score = (
            cpu_score * 0.2 +
            memory_score * 0.2 +
            delay_score * 0.3 +
            error_score * 0.3
        )

        return max(0.0, min(100.0, health_score))

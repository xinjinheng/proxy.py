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
from typing import Dict, List, Optional, Callable
from .node import ClusterNode
from .consistent_hash import ConsistentHash


class LoadBalancerMode(enum.Enum):
    """Load balancer modes."""
    CONSISTENT_HASH = 0
    ROUND_ROBIN = 1
    LEAST_CONNECTIONS = 2
    LEAST_LOAD = 3


class LoadBalancer:
    """Smart load balancer with adaptive routing."""

    def __init__(self, mode: LoadBalancerMode = LoadBalancerMode.CONSISTENT_HASH):
        self.mode = mode
        self.nodes: Dict[str, ClusterNode] = {}  # node_id -> ClusterNode
        self.consistent_hash = ConsistentHash()
        self.round_robin_index = 0
        self.connections: Dict[str, int] = {}  # node_id -> connection count
        self.lock = threading.Lock()
        self.evaluation_interval = 1.0  # 1s evaluation interval
        self.is_running = False
        self.monitor_thread: threading.Thread = None

    def start(self):
        """Start the load balancer."""
        if not self.is_running:
            self.is_running = True
            self.monitor_thread = threading.Thread(target=self._monitor_loop)
            self.monitor_thread.daemon = True
            self.monitor_thread.start()

    def stop(self):
        """Stop the load balancer."""
        self.is_running = False
        if self.monitor_thread:
            self.monitor_thread.join()

    def add_node(self, node: ClusterNode):
        """Add a node to the load balancer."""
        with self.lock:
            self.nodes[node.node_id] = node
            self.consistent_hash.add_node(node.node_id)
            if node.node_id not in self.connections:
                self.connections[node.node_id] = 0

    def remove_node(self, node_id: str):
        """Remove a node from the load balancer."""
        with self.lock:
            self.nodes.pop(node_id, None)
            self.consistent_hash.remove_node(node_id)
            self.connections.pop(node_id, None)

    def route_request(self, key: Optional[str] = None) -> Optional[ClusterNode]:
        """Route a request to the appropriate node."""
        with self.lock:
            healthy_nodes = [node for node in self.nodes.values() if node.status == node.NodeStatus.HEALTHY]
            if not healthy_nodes:
                return None

            if self.mode == LoadBalancerMode.CONSISTENT_HASH and key:
                node_id = self.consistent_hash.get_node(key)
                return self.nodes.get(node_id)
            elif self.mode == LoadBalancerMode.ROUND_ROBIN:
                selected_node = healthy_nodes[self.round_robin_index % len(healthy_nodes)]
                self.round_robin_index += 1
                return selected_node
            elif self.mode == LoadBalancerMode.LEAST_CONNECTIONS:
                # Find node with least connections
                min_connections = min(self.connections.get(node.node_id, 0) for node in healthy_nodes)
                candidates = [node for node in healthy_nodes if self.connections.get(node.node_id, 0) == min_connections]
                return random.choice(candidates) if candidates else None
            elif self.mode == LoadBalancerMode.LEAST_LOAD:
                # Find node with lowest load score
                min_load = min(node.load_score for node in healthy_nodes)
                candidates = [node for node in healthy_nodes if node.load_score == min_load]
                return random.choice(candidates) if candidates else None
            else:
                # Default to consistent hash
                node_id = self.consistent_hash.get_node(key or str(time.time()))
                return self.nodes.get(node_id)

    def increment_connections(self, node_id: str):
        """Increment connection count for a node."""
        with self.lock:
            if node_id in self.connections:
                self.connections[node_id] += 1

    def decrement_connections(self, node_id: str):
        """Decrement connection count for a node."""
        with self.lock:
            if node_id in self.connections and self.connections[node_id] > 0:
                self.connections[node_id] -= 1

    def _monitor_loop(self):
        """Periodic load evaluation loop."""
        while self.is_running:
            time.sleep(self.evaluation_interval)
            with self.lock:
                # Check for load balancing
                if len(self.nodes) < 2:
                    continue

                # Calculate average load
                healthy_nodes = [node for node in self.nodes.values() if node.status == node.NodeStatus.HEALTHY]
                if not healthy_nodes:
                    continue

                avg_load = sum(node.load_score for node in healthy_nodes) / len(healthy_nodes)
                
                # Check for load skew
                for node in healthy_nodes:
                    if node.load_score > avg_load * 1.5:
                        # Node is overloaded, trigger traffic migration
                        print(f"Node {node.node_id} is overloaded (load: {node.load_score:.2f}, avg: {avg_load:.2f})")
                        # In real implementation, we'd migrate some connections

    def set_mode(self, mode: LoadBalancerMode):
        """Set the load balancer mode."""
        with self.lock:
            self.mode = mode

    def get_mode(self) -> LoadBalancerMode:
        """Get the current load balancer mode."""
        with self.lock:
            return self.mode

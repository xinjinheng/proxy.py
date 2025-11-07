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
import uuid
from typing import Dict, Any, Optional


class NodeStatus(enum.Enum):
    """Cluster node status."""
    HEALTHY = 0
    UNHEALTHY = 1
    DEAD = 2
    JOINING = 3
    LEAVING = 4


class ClusterNode:
    """Cluster node representation."""

    def __init__(self, host: str, port: int, node_id: Optional[str] = None):
        self.node_id = node_id or str(uuid.uuid4())
        self.host = host
        self.port = port
        self.status = NodeStatus.JOINING
        self.health_score = 0.0  # 0-100, higher = healthier
        self.load_score = 0.0    # 0-100, higher = more loaded
        self.last_heartbeat = 0.0
        self.metadata: Dict[str, Any] = {}

    def update_health(self, health_score: float):
        """Update node health score."""
        self.health_score = max(0.0, min(100.0, health_score))
        if self.health_score < 50.0:
            self.status = NodeStatus.UNHEALTHY
        else:
            self.status = NodeStatus.HEALTHY

    def update_load(self, load_score: float):
        """Update node load score."""
        self.load_score = max(0.0, min(100.0, load_score))

    def update_heartbeat(self, timestamp: float):
        """Update last heartbeat timestamp."""
        self.last_heartbeat = timestamp

    def is_alive(self) -> bool:
        """Check if node is alive."""
        return self.status in [NodeStatus.HEALTHY, NodeStatus.UNHEALTHY, NodeStatus.JOINING]

    def to_dict(self) -> Dict[str, Any]:
        """Convert node to dictionary for serialization."""
        return {
            'node_id': self.node_id,
            'host': self.host,
            'port': self.port,
            'status': self.status.name,
            'health_score': self.health_score,
            'load_score': self.load_score,
            'last_heartbeat': self.last_heartbeat,
            'metadata': self.metadata
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'ClusterNode':
        """Create node from dictionary."""
        node = cls(
            host=data['host'],
            port=data['port'],
            node_id=data['node_id']
        )
        node.status = NodeStatus[data['status']]
        node.health_score = data['health_score']
        node.load_score = data['load_score']
        node.last_heartbeat = data['last_heartbeat']
        node.metadata = data['metadata']
        return node

    def __eq__(self, other):
        if isinstance(other, ClusterNode):
            return self.node_id == other.node_id
        return False

    def __hash__(self):
        return hash(self.node_id)

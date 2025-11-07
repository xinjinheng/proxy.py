# -*- coding: utf-8 -*-
"""
    proxy.py
    ~~~~~~~~
    ⚡⚡⚡ Fast, Lightweight, Pluggable, TLS interception capable proxy server focused on
    Network monitoring, controls & Application development, testing, debugging.

    :copyright: (c) 2013-present by Abhinav Singh and contributors.
    :license: BSD, see LICENSE for more details.
"""

import hashlib
from typing import List, Optional, Dict


class ConsistentHash:
    """Consistent hashing implementation for request routing."""

    def __init__(self, replicas: int = 100):
        self.replicas = replicas
        self.ring: Dict[int, str] = {}  # hash value -> node_id
        self.nodes: List[str] = []  # List of node IDs

    def add_node(self, node_id: str):
        """Add a node to the hash ring."""
        for i in range(self.replicas):
            key = self._hash(f"{node_id}-{i}")
            self.ring[key] = node_id
        self.nodes.append(node_id)
        self.nodes.sort()

    def remove_node(self, node_id: str):
        """Remove a node from the hash ring."""
        for i in range(self.replicas):
            key = self._hash(f"{node_id}-{i}")
            self.ring.pop(key, None)
        if node_id in self.nodes:
            self.nodes.remove(node_id)

    def get_node(self, key: str) -> Optional[str]:
        """Get the node responsible for the given key."""
        if not self.ring:
            return None

        hash_key = self._hash(key)
        
        # Find the first node with hash >= hash_key
        for node_hash in sorted(self.ring.keys()):
            if node_hash >= hash_key:
                return self.ring[node_hash]
        
        # Wrap around to the first node
        return self.ring[sorted(self.ring.keys())[0]] if self.ring else None

    def _hash(self, key: str) -> int:
        """Generate a hash value for the key."""
        return int(hashlib.md5(key.encode('utf-8')).hexdigest(), 16)

    def get_all_nodes(self) -> List[str]:
        """Get all nodes in the ring."""
        return self.nodes.copy()

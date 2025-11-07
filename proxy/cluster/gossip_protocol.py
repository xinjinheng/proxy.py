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
from typing import Dict, List, Optional
from .node import ClusterNode


class GossipProtocol:
    """Gossip protocol implementation for cluster state synchronization."""

    def __init__(self, local_node: ClusterNode, gossip_interval: float = 0.5):
        self.local_node = local_node
        self.gossip_interval = gossip_interval
        self.nodes: Dict[str, ClusterNode] = {local_node.node_id: local_node}
        self.lock = threading.Lock()
        self.is_running = False
        self.gossip_thread: threading.Thread = None

    def start(self):
        """Start the gossip protocol."""
        if not self.is_running:
            self.is_running = True
            self.gossip_thread = threading.Thread(target=self._gossip_loop)
            self.gossip_thread.daemon = True
            self.gossip_thread.start()

    def stop(self):
        """Stop the gossip protocol."""
        self.is_running = False
        if self.gossip_thread:
            self.gossip_thread.join()

    def add_peer(self, peer: ClusterNode):
        """Add a peer node to the gossip network."""
        with self.lock:
            self.nodes[peer.node_id] = peer

    def remove_peer(self, node_id: str):
        """Remove a peer node from the gossip network."""
        with self.lock:
            self.nodes.pop(node_id, None)

    def update_local_state(self):
        """Update local node state."""
        with self.lock:
            self.nodes[self.local_node.node_id] = self.local_node

    def get_all_nodes(self) -> List[ClusterNode]:
        """Get all known nodes."""
        with self.lock:
            return list(self.nodes.values())

    def _gossip_loop(self):
        """Periodic gossip loop."""
        while self.is_running:
            time.sleep(self.gossip_interval)
            with self.lock:
                if len(self.nodes) <= 1:
                    continue  # No peers to gossip with

                # Select a random peer to gossip with
                peer_node = random.choice(list(self.nodes.values()))
                if peer_node.node_id == self.local_node.node_id:
                    continue

                # Select a subset of nodes to gossip about
                gossip_nodes = random.sample(list(self.nodes.values()), min(5, len(self.nodes)))

                # Simulate gossiping (send state to peer)
                self._send_gossip(peer_node, gossip_nodes)

    def _send_gossip(self, peer: ClusterNode, nodes: List[ClusterNode]):
        """Send gossip message to a peer.
        
        In real implementation, this would use network communication.
        """
        # Mock implementation for demonstration
        print(f"Gossiping to {peer.node_id} about {[n.node_id for n in nodes]}")
        
        # Simulate receiving updated state from peer
        self._receive_gossip(peer, nodes)

    def _receive_gossip(self, sender: ClusterNode, nodes: List[ClusterNode]):
        """Receive gossip message from a peer."""
        with self.lock:
            for node in nodes:
                existing_node = self.nodes.get(node.node_id)
                if not existing_node:
                    # New node, add it
                    self.nodes[node.node_id] = node
                elif node.last_heartbeat > existing_node.last_heartbeat:
                    # Update with newer state
                    self.nodes[node.node_id] = node

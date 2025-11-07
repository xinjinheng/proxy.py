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
import random
from typing import Dict, List, Optional
from .node import ClusterNode


class RaftState(enum.Enum):
    """Raft node states."""
    FOLLOWER = 0
    CANDIDATE = 1
    LEADER = 2


class RaftProtocol:
    """Raft consensus protocol implementation."""

    def __init__(self, local_node: ClusterNode, election_timeout_range: tuple = (150, 300)):
        self.local_node = local_node
        self.state = RaftState.FOLLOWER
        self.current_term = 0
        self.voted_for: Optional[str] = None
        self.log: List[Dict] = []  # Log entries
        self.commit_index = 0
        self.last_applied = 0
        self.next_index: Dict[str, int] = {}  # For leader: next log index to send to each follower
        self.match_index: Dict[str, int] = {}  # For leader: highest log index known to be replicated on each follower
        self.nodes: Dict[str, ClusterNode] = {local_node.node_id: local_node}
        self.election_timeout_range = election_timeout_range
        self.election_timeout = self._random_election_timeout()
        self.heartbeat_interval = 50  # 50ms
        self.lock = threading.Lock()
        self.is_running = False
        self.raft_thread: threading.Thread = None
        self.last_heartbeat_received = time.time()

    def start(self):
        """Start the Raft protocol."""
        if not self.is_running:
            self.is_running = True
            self.raft_thread = threading.Thread(target=self._raft_loop)
            self.raft_thread.daemon = True
            self.raft_thread.start()

    def stop(self):
        """Stop the Raft protocol."""
        self.is_running = False
        if self.raft_thread:
            self.raft_thread.join()

    def add_node(self, node: ClusterNode):
        """Add a node to the Raft cluster."""
        with self.lock:
            self.nodes[node.node_id] = node
            if self.state == RaftState.LEADER:
                self.next_index[node.node_id] = len(self.log)
                self.match_index[node.node_id] = 0

    def remove_node(self, node_id: str):
        """Remove a node from the Raft cluster."""
        with self.lock:
            self.nodes.pop(node_id, None)
            self.next_index.pop(node_id, None)
            self.match_index.pop(node_id, None)

    def append_entries(self, term: int, leader_id: str, prev_log_index: int, prev_log_term: int, entries: List[Dict], leader_commit: int) -> bool:
        """Append entries RPC handler."""
        with self.lock:
            # Check if term is valid
            if term < self.current_term:
                return False

            # Update term if needed
            if term > self.current_term:
                self.current_term = term
                self.state = RaftState.FOLLOWER
                self.voted_for = None

            # Reset election timeout
            self.election_timeout = self._random_election_timeout()
            self.last_heartbeat_received = time.time()

            # Check prev log entry
            if prev_log_index > len(self.log) - 1:
                return False
            if prev_log_index >= 0 and self.log[prev_log_index]['term'] != prev_log_term:
                return False

            # Append entries
            for i, entry in enumerate(entries):
                index = prev_log_index + 1 + i
                if index < len(self.log):
                    if self.log[index]['term'] != entry['term']:
                        # Replace conflicting entries
                        self.log = self.log[:index]
                        self.log.append(entry)
                else:
                    self.log.append(entry)

            # Update commit index
            if leader_commit > self.commit_index:
                self.commit_index = min(leader_commit, len(self.log) - 1)

            return True

    def request_vote(self, term: int, candidate_id: str, last_log_index: int, last_log_term: int) -> bool:
        """Request vote RPC handler."""
        with self.lock:
            # Check term
            if term < self.current_term:
                return False

            if term > self.current_term:
                self.current_term = term
                self.state = RaftState.FOLLOWER
                self.voted_for = None

            # Check if already voted for someone else in this term
            if self.voted_for is not None and self.voted_for != candidate_id:
                return False

            # Check if candidate's log is at least as up-to-date as receiver's log
            last_log_term_local = self.log[-1]['term'] if self.log else 0
            last_log_index_local = len(self.log) - 1
            if last_log_term < last_log_term_local:
                return False
            if last_log_term == last_log_term_local and last_log_index < last_log_index_local:
                return False

            # Grant vote
            self.voted_for = candidate_id
            self.election_timeout = self._random_election_timeout()
            return True

    def _raft_loop(self):
        """Main Raft loop."""
        while self.is_running:
            if self.state == RaftState.FOLLOWER:
                self._follower_loop()
            elif self.state == RaftState.CANDIDATE:
                self._candidate_loop()
            elif self.state == RaftState.LEADER:
                self._leader_loop()

    def _follower_loop(self):
        """Follower state loop."""
        while self.state == RaftState.FOLLOWER and self.is_running:
            time.sleep(0.01)  # 10ms check interval
            if time.time() - self.last_heartbeat_received > self.election_timeout / 1000.0:
                # Election timeout, become candidate
                self._become_candidate()

    def _candidate_loop(self):
        """Candidate state loop."""
        with self.lock:
            self.current_term += 1
            self.voted_for = self.local_node.node_id
            vote_count = 1

        # Send request votes to all other nodes
        for node_id, node in self.nodes.items():
            if node_id != self.local_node.node_id:
                # Simulate sending request vote
                last_log_index = len(self.log) - 1
                last_log_term = self.log[-1]['term'] if self.log else 0
                # Mock response
                vote_granted = random.choice([True, False])  # Random for demonstration
                if vote_granted:
                    vote_count += 1

        # Check if we got majority
        majority = (len(self.nodes) // 2) + 1
        if vote_count >= majority:
            self._become_leader()
        else:
            # Wait for election timeout or new term
            time.sleep(self.election_timeout / 1000.0)

    def _leader_loop(self):
        """Leader state loop."""
        while self.state == RaftState.LEADER and self.is_running:
            # Send heartbeats
            for node_id, node in self.nodes.items():
                if node_id != self.local_node.node_id:
                    # Simulate sending append entries (heartbeat)
                    self.append_entries(self.current_term, self.local_node.node_id, len(self.log) - 1, self.log[-1]['term'] if self.log else 0, [], self.commit_index)
            time.sleep(self.heartbeat_interval / 1000.0)

    def _become_candidate(self):
        """Transition to candidate state."""
        with self.lock:
            self.state = RaftState.CANDIDATE
            self.current_term += 1
            self.voted_for = self.local_node.node_id
            self.election_timeout = self._random_election_timeout()

    def _become_leader(self):
        """Transition to leader state."""
        with self.lock:
            self.state = RaftState.LEADER
            for node_id in self.nodes:
                self.next_index[node_id] = len(self.log)
                self.match_index[node_id] = 0

    def _random_election_timeout(self) -> int:
        """Generate a random election timeout in milliseconds."""
        return random.randint(*self.election_timeout_range)

    def get_state(self) -> RaftState:
        """Get current Raft state."""
        with self.lock:
            return self.state

    def get_current_term(self) -> int:
        """Get current term."""
        with self.lock:
            return self.current_term

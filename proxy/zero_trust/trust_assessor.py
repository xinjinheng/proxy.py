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
import time
import threading
from typing import Dict, Any, Optional


class TrustLevel(enum.Enum):
    """Trust levels for access control."""
    LOW = 0       # < 50: High risk, require 2FA
    MEDIUM = 1    # 50-80: Medium risk, limit high-risk APIs
    HIGH = 2      # > 80: Low risk, full access


class TrustAssessor:
    """Assess trust level based on traffic fingerprint and behavior."""

    def __init__(self, initial_trust: int = 30, trust_decay: float = 0.01, trust_increment: float = 0.5):
        self.initial_trust = initial_trust
        self.trust_decay = trust_decay
        self.trust_increment = trust_increment
        self.trust_scores: Dict[str, Dict[str, Any]] = {}  # identity_id -> {trust_score, last_update, behavior_history}

    def get_trust_score(self, identity_id: str) -> int:
        """Get current trust score for an identity."""
        with self.lock:
            if identity_id not in self.trust_scores:
                return self.initial_trust
            
            # Update trust score with decay
            trust_data = self.trust_scores[identity_id]
            elapsed_time = time.time() - trust_data['last_update']
            decay = self.trust_decay * elapsed_time
            new_score = max(0, min(100, trust_data['trust_score'] - decay))
            
            trust_data['trust_score'] = new_score
            trust_data['last_update'] = time.time()
            
            return int(new_score)

    def update_trust_score(self, identity_id: str, similarity: float, threshold: float = 0.8):
        """Update trust score based on fingerprint similarity."""
        with self.lock:
            if identity_id not in self.trust_scores:
                self.trust_scores[identity_id] = {
                    'trust_score': self.initial_trust,
                    'last_update': time.time(),
                    'behavior_history': []
                }
            
            trust_data = self.trust_scores[identity_id]
            
            if similarity >= threshold:
                # Increase trust for consistent behavior
                new_score = min(100, trust_data['trust_score'] + self.trust_increment)
            else:
                # Decrease trust for inconsistent behavior
                new_score = max(0, trust_data['trust_score'] - self.trust_increment * 2)
            
            trust_data['trust_score'] = new_score
            trust_data['last_update'] = time.time()
            trust_data['behavior_history'].append({
                'timestamp': time.time(),
                'similarity': similarity,
                'trust_score': new_score
            })
            
            # Keep only last 100 behavior records
            if len(trust_data['behavior_history']) > 100:
                trust_data['behavior_history'] = trust_data['behavior_history'][-100:]

    def get_trust_level(self, identity_id: str) -> TrustLevel:
        """Get trust level based on current score."""
        score = self.get_trust_score(identity_id)
        if score < 50:
            return TrustLevel.LOW
        elif 50 <= score < 80:
            return TrustLevel.MEDIUM
        else:
            return TrustLevel.HIGH

    def detect_fingerprint_mutation(self, identity_id: str, similarity: float, threshold: float = 0.5) -> bool:
        """Detect if fingerprint has mutated significantly."""
        if similarity < threshold:
            # Significant mutation detected
            self.update_trust_score(identity_id, similarity, threshold)
            return True
        return False

    def add_behavior(self, identity_id: str, behavior: Dict[str, Any]):
        """Add behavior data for trust assessment."""
        with self.lock:
            if identity_id not in self.trust_scores:
                self.trust_scores[identity_id] = {
                    'trust_score': self.initial_trust,
                    'last_update': time.time(),
                    'behavior_history': []
                }
            
            self.trust_scores[identity_id]['behavior_history'].append({
                'timestamp': time.time(),
                'behavior': behavior
            })
            
            # Keep only last 100 behavior records
            if len(self.trust_scores[identity_id]['behavior_history']) > 100:
                self.trust_scores[identity_id]['behavior_history'] = self.trust_scores[identity_id]['behavior_history'][-100:]

    def reset_trust(self, identity_id: str):
        """Reset trust score for an identity."""
        with self.lock:
            if identity_id in self.trust_scores:
                self.trust_scores[identity_id]['trust_score'] = self.initial_trust
                self.trust_scores[identity_id]['last_update'] = time.time()

    def remove_identity(self, identity_id: str):
        """Remove an identity from trust assessment."""
        with self.lock:
            self.trust_scores.pop(identity_id, None)

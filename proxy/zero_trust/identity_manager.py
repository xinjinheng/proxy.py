# -*- coding: utf-8 -*-
"""
    proxy.py
    ~~~~~~~~
    ⚡⚡⚡ Fast, Lightweight, Pluggable, TLS interception capable proxy server focused on
    Network monitoring, controls & Application development, testing, debugging.

    :copyright: (c) 2013-present by Abhinav Singh and contributors.
    :license: BSD, see LICENSE for more details.
"""

import uuid
import hashlib
import time
import threading
from typing import Dict, Any, Optional, List
import numpy as np
from .feature_extractor import FeatureExtractor
from .similarity_calculator import SimilarityCalculator


class IdentityManager:
    """Manage identities based on traffic fingerprints."""

    def __init__(self, similarity_threshold: float = 0.8):
        self.identities: Dict[str, Dict[str, Any]] = {}  # identity_id -> {feature_vector, fingerprint_data, devices}
        self.feature_extractor = FeatureExtractor()
        self.similarity_calculator = SimilarityCalculator()
        self.similarity_threshold = similarity_threshold
        self.lock = threading.Lock()

    def create_identity(self, fingerprint_data: Dict[str, Any]) -> str:
        """Create a new identity from fingerprint data."""
        feature_vector = self.feature_extractor.extract_feature_vector(fingerprint_data)
        identity_id = str(uuid.uuid4())
        
        with self.lock:
            self.identities[identity_id] = {
                'feature_vector': feature_vector,
                'fingerprint_data': fingerprint_data,
                'devices': [fingerprint_data],
                'last_seen': time.time()
            }
        
        return identity_id

    def identify(self, fingerprint_data: Dict[str, Any]) -> Optional[str]:
        """Identify an existing identity from fingerprint data."""
        feature_vector = self.feature_extractor.extract_feature_vector(fingerprint_data)
        
        with self.lock:
            if not self.identities:
                return None
            
            # Find the most similar identity
            best_identity = None
            best_similarity = 0.0
            
            for identity_id, identity_data in self.identities.items():
                similarity = self.similarity_calculator.cosine_similarity(
                    feature_vector, identity_data['feature_vector']
                )
                
                # Check header order similarity if available
                if 'http' in fingerprint_data and 'http' in identity_data['fingerprint_data']:
                    seq1 = fingerprint_data['http'].get('header_order', [])
                    seq2 = identity_data['fingerprint_data']['http'].get('header_order', [])
                    if seq1 and seq2:
                        edit_sim = self.similarity_calculator.normalized_edit_similarity(seq1, seq2)
                        similarity = (similarity * 0.7) + (edit_sim * 0.3)
                
                if similarity > best_similarity:
                    best_similarity = similarity
                    best_identity = identity_id
            
            if best_similarity >= self.similarity_threshold:
                # Update identity with new fingerprint data
                self.identities[best_identity]['last_seen'] = time.time()
                self.identities[best_identity]['devices'].append(fingerprint_data)
                # Keep only last 10 devices
                if len(self.identities[best_identity]['devices']) > 10:
                    self.identities[best_identity]['devices'] = self.identities[best_identity]['devices'][-10:]
                return best_identity
            
            return None

    def get_identity(self, identity_id: str) -> Optional[Dict[str, Any]]:
        """Get identity data by ID."""
        with self.lock:
            return self.identities.get(identity_id)

    def update_identity(self, identity_id: str, fingerprint_data: Dict[str, Any]):
        """Update identity with new fingerprint data."""
        with self.lock:
            if identity_id in self.identities:
                feature_vector = self.feature_extractor.extract_feature_vector(fingerprint_data)
                self.identities[identity_id]['feature_vector'] = feature_vector
                self.identities[identity_id]['fingerprint_data'] = fingerprint_data
                self.identities[identity_id]['last_seen'] = time.time()

    def remove_identity(self, identity_id: str):
        """Remove an identity."""
        with self.lock:
            self.identities.pop(identity_id, None)

    def get_all_identities(self) -> List[str]:
        """Get all identity IDs."""
        with self.lock:
            return list(self.identities.keys())

    def get_identity_devices(self, identity_id: str) -> Optional[List[Dict[str, Any]]]:
        """Get all devices associated with an identity."""
        with self.lock:
            if identity_id in self.identities:
                return self.identities[identity_id]['devices']
            return None

    def cleanup_old_identities(self, max_inactive_time: float = 3600):
        """Remove identities that haven't been seen in a while."""
        current_time = time.time()
        with self.lock:
            for identity_id, identity_data in list(self.identities.items()):
                if current_time - identity_data['last_seen'] > max_inactive_time:
                    del self.identities[identity_id]

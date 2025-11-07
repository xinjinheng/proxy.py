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
import numpy as np
from typing import Dict, Any, List


class FeatureExtractor:
    """Extract feature vectors from traffic fingerprint data."""

    def __init__(self):
        self.feature_list = self._get_feature_list()

    def _get_feature_list(self) -> List[str]:
        """Define the list of features to extract."""
        return [
            # TCP features
            'tcp_mss',
            'tcp_window_size',
            'tcp_window_scale',
            'tcp_sack_ok',
            'tcp_timestamp_ok',
            'tcp_nagle_disabled',
            
            # TLS features
            'tls_version',
            'tls_cipher_suites_count',
            'tls_extensions_count',
            'tls_has_sni',
            
            # HTTP features
            'http_method',
            'http_has_user_agent',
            'http_has_accept',
            'http_has_accept_language',
            'http_has_accept_encoding',
            'http_has_connection',
            'http_header_count',
            
            # DNS features
            'dns_qdcount',
            'dns_ancount',
            'dns_nscount',
            'dns_arcount',
            'dns_recursion_desired',
        ]

    def extract_tcp_features(self, tcp_data: Dict[str, Any]) -> Dict[str, float]:
        """Extract TCP features."""
        features = {}
        features['tcp_mss'] = tcp_data.get('mss', 1460) / 1460.0  # Normalize
        features['tcp_window_size'] = tcp_data.get('window_size', 65535) / 65535.0  # Normalize
        features['tcp_window_scale'] = tcp_data.get('window_scale', 8) / 14.0  # Normalize (max scale is 14)
        features['tcp_sack_ok'] = 1.0 if tcp_data.get('sack_ok', False) else 0.0
        features['tcp_timestamp_ok'] = 1.0 if tcp_data.get('timestamp_ok', False) else 0.0
        features['tcp_nagle_disabled'] = 1.0 if tcp_data.get('nagle_disabled', False) else 0.0
        return features

    def extract_tls_features(self, tls_data: Dict[str, Any]) -> Dict[str, float]:
        """Extract TLS features."""
        features = {}
        features['tls_version'] = hash(tls_data.get('version', '0303')) % 1000 / 1000.0  # Hash version to float
        features['tls_cipher_suites_count'] = len(tls_data.get('cipher_suites', [])) / 100.0  # Normalize
        features['tls_extensions_count'] = len(tls_data.get('extensions', [])) / 50.0  # Normalize
        features['tls_has_sni'] = 1.0 if 0 in tls_data.get('extensions', []) else 0.0  # SNI extension is type 0
        return features

    def extract_http_features(self, http_data: Dict[str, Any]) -> Dict[str, float]:
        """Extract HTTP features."""
        features = {}
        features['http_method'] = hash(http_data.get('method', 'GET')) % 10 / 10.0  # Hash method to float
        features['http_has_user_agent'] = 1.0 if 'user_agent' in http_data else 0.0
        features['http_has_accept'] = 1.0 if 'accept' in http_data else 0.0
        features['http_has_accept_language'] = 1.0 if 'accept_language' in http_data else 0.0
        features['http_has_accept_encoding'] = 1.0 if 'accept_encoding' in http_data else 0.0
        features['http_has_connection'] = 1.0 if 'connection' in http_data else 0.0
        features['http_header_count'] = len(http_data.get('header_order', [])) / 20.0  # Normalize (max 20 headers)
        return features

    def extract_dns_features(self, dns_data: Dict[str, Any]) -> Dict[str, float]:
        """Extract DNS features."""
        features = {}
        features['dns_qdcount'] = dns_data.get('qdcount', 1) / 10.0  # Normalize
        features['dns_ancount'] = dns_data.get('ancount', 0) / 10.0  # Normalize
        features['dns_nscount'] = dns_data.get('nscount', 0) / 10.0  # Normalize
        features['dns_arcount'] = dns_data.get('arcount', 0) / 10.0  # Normalize
        features['dns_recursion_desired'] = 1.0 if dns_data.get('recursion_desired', False) else 0.0
        return features

    def extract_feature_vector(self, fingerprint_data: Dict[str, Any]) -> np.ndarray:
        """Extract feature vector from complete fingerprint data."""
        features = {}
        
        if 'tcp' in fingerprint_data:
            features.update(self.extract_tcp_features(fingerprint_data['tcp']))
        
        if 'tls' in fingerprint_data:
            features.update(self.extract_tls_features(fingerprint_data['tls']))
        
        if 'http' in fingerprint_data:
            features.update(self.extract_http_features(fingerprint_data['http']))
        
        if 'dns' in fingerprint_data:
            features.update(self.extract_dns_features(fingerprint_data['dns']))
        
        # Create feature vector in the defined order
        vector = []
        for feature_name in self.feature_list:
            vector.append(features.get(feature_name, 0.0))
        
        return np.array(vector)

    def extract_header_order_feature(self, header_order: List[str]) -> float:
        """Extract header order feature using hash."""
        if not header_order:
            return 0.0
        header_str = ':'.join(header_order)
        return hash(header_str) % 10000 / 10000.0

    def get_feature_dimension(self) -> int:
        """Get the dimension of the feature vector."""
        return len(self.feature_list)

# -*- coding: utf-8 -*-
"""
    proxy.py
    ~~~~~~~~
    ⚡⚡⚡ Fast, Lightweight, Pluggable, TLS interception capable proxy server focused on
    Network monitoring, controls & Application development, testing, debugging.

    :copyright: (c) 2013-present by Abhinav Singh and contributors.
    :license: BSD, see LICENSE for more details.
"""

import socket
import time
from typing import Dict, Any, Optional


class TrafficFingerprintCollector:
    """Collect traffic fingerprint features from network connections."""

    def __init__(self):
        self.fingerprint_features: Dict[str, Any] = {}

    def collect_tcp_features(self, sock: socket.socket) -> Dict[str, Any]:
        """Collect TCP layer fingerprint features."""
        tcp_features = {}
        try:
            # Get TCP options
            tcp_info = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1024)
            # Note: TCP_INFO format is platform-specific, this is a mock implementation
            tcp_features['mss'] = 1460  # Maximum segment size
            tcp_features['window_size'] = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 4)
            tcp_features['window_scale'] = 8  # Window scaling factor
            tcp_features['sack_ok'] = True  # Selective Acknowledgment support
            tcp_features['timestamp_ok'] = True  # TCP timestamps support
            tcp_features['nagle_disabled'] = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 4) != 0
        except Exception as e:
            pass
        return tcp_features

    def collect_tls_features(self, tls_handshake: bytes) -> Dict[str, Any]:
        """Collect TLS layer fingerprint features."""
        tls_features = {}
        try:
            # Parse TLS Client Hello
            if len(tls_handshake) < 5:
                return tls_features
            
            # TLS record header: 5 bytes
            content_type = tls_handshake[0]
            version = tls_handshake[1:3]
            length = int.from_bytes(tls_handshake[3:5], byteorder='big')
            
            if content_type == 22 and version in (b'\x03\x01', b'\x03\x02', b'\x03\x03', b'\x03\x04'):  # Handshake record
                handshake = tls_handshake[5:5+length]
                if len(handshake) < 4:
                    return tls_features
                
                handshake_type = handshake[0]
                handshake_length = int.from_bytes(handshake[1:4], byteorder='big')
                
                if handshake_type == 1:  # Client Hello
                    tls_features['version'] = version.hex()
                    tls_features['cipher_suites'] = []
                    tls_features['extensions'] = []
                    
                    # Skip random (32 bytes)
                    pos = 4 + 32
                    
                    # Session ID length
                    session_id_len = handshake[pos]
                    pos += 1 + session_id_len
                    
                    # Cipher suites
                    cipher_suites_len = int.from_bytes(handshake[pos:pos+2], byteorder='big')
                    pos += 2
                    for i in range(0, cipher_suites_len, 2):
                        cipher_suite = handshake[pos+i:pos+i+2].hex()
                        tls_features['cipher_suites'].append(cipher_suite)
                    
                    # Compression methods
                    compression_len = handshake[pos]
                    pos += 1 + compression_len
                    
                    # Extensions
                    extensions_len = int.from_bytes(handshake[pos:pos+2], byteorder='big')
                    pos += 2
                    while pos < len(handshake):
                        ext_type = int.from_bytes(handshake[pos:pos+2], byteorder='big')
                        ext_len = int.from_bytes(handshake[pos+2:pos+4], byteorder='big')
                        tls_features['extensions'].append(ext_type)
                        pos += 4 + ext_len
        except Exception as e:
            pass
        return tls_features

    def collect_http_features(self, request_headers: Dict[str, str]) -> Dict[str, Any]:
        """Collect HTTP layer fingerprint features."""
        http_features = {}
        http_features['method'] = request_headers.get('method', '')
        http_features['path'] = request_headers.get('path', '')
        http_features['protocol'] = request_headers.get('protocol', '')
        http_features['user_agent'] = request_headers.get('user-agent', '')
        http_features['accept'] = request_headers.get('accept', '')
        http_features['accept_language'] = request_headers.get('accept-language', '')
        http_features['accept_encoding'] = request_headers.get('accept-encoding', '')
        http_features['connection'] = request_headers.get('connection', '')
        http_features['upgrade_insecure_requests'] = request_headers.get('upgrade-insecure-requests', '')
        http_features['header_order'] = list(request_headers.keys())  # Header order is important for fingerprinting
        return http_features

    def collect_dns_features(self, dns_query: bytes) -> Dict[str, Any]:
        """Collect DNS layer fingerprint features."""
        dns_features = {}
        try:
            if len(dns_query) < 12:
                return dns_features
            
            # DNS header
            transaction_id = dns_query[:2]
            flags = dns_query[2:4]
            qdcount = int.from_bytes(dns_query[4:6], byteorder='big')
            ancount = int.from_bytes(dns_query[6:8], byteorder='big')
            nscount = int.from_bytes(dns_query[8:10], byteorder='big')
            arcount = int.from_bytes(dns_query[10:12], byteorder='big')
            
            dns_features['qdcount'] = qdcount
            dns_features['ancount'] = ancount
            dns_features['nscount'] = nscount
            dns_features['arcount'] = arcount
            dns_features['recursion_desired'] = (flags[1] & 0x01) != 0
            dns_features['truncated'] = (flags[1] & 0x02) != 0
            dns_features['recursion_available'] = (flags[1] & 0x80) != 0
        except Exception as e:
            pass
        return dns_features

    def collect_all_features(self, sock: Optional[socket.socket] = None, 
                           tls_handshake: Optional[bytes] = None, 
                           request_headers: Optional[Dict[str, str]] = None, 
                           dns_query: Optional[bytes] = None) -> Dict[str, Any]:
        """Collect all fingerprint features from available data."""
        features = {}
        
        if sock:
            features['tcp'] = self.collect_tcp_features(sock)
        
        if tls_handshake:
            features['tls'] = self.collect_tls_features(tls_handshake)
        
        if request_headers:
            features['http'] = self.collect_http_features(request_headers)
        
        if dns_query:
            features['dns'] = self.collect_dns_features(dns_query)
        
        features['timestamp'] = time.time()
        
        return features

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
from typing import Dict, Any, Optional
from ..http.parser import HttpParser
from ..http.websocket.frame import WebsocketFrame


class ApplicationType(enum.Enum):
    """Application types for traffic classification."""
    UNKNOWN = 0
    VIDEO = 1
    TEXT = 2
    REAL_TIME_COMMUNICATION = 3  # WebSocket, VoIP, etc.
    FILE_DOWNLOAD = 4
    OTHER = 5


class SLATag(enum.Enum):
    """SLA tags for traffic priority."""
    GOLD = 0  # Highest priority
    SILVER = 1
    BRONZE = 2  # Lowest priority


class FlowClassifier:
    """Deep Packet Inspection (DPI) based traffic classifier."""

    def __init__(self):
        # Initialize DPI rules
        self.video_extensions = {b'.mp4', b'.avi', b'.mov', b'.wmv', b'.flv', b'.webm'}
        self.text_extensions = {b'.txt', b'.html', b'.css', b'.js', b'.json', b'.xml'}
        self.real_time_ports = {8080, 8443, 5060, 5061, 5038, 9080}  # WebSocket, SIP, etc.

    def classify_http_request(self, request: HttpParser) -> ApplicationType:
        """Classify HTTP request based on DPI."""
        if not request.path:
            return ApplicationType.UNKNOWN

        # Check for WebSocket upgrade
        if request.method == b'GET':
            headers = request.headers or {}
            if b'Upgrade' in headers:
                upgrade_header = headers[b'Upgrade'][0].lower()
                if b'websocket' in upgrade_header:
                    return ApplicationType.REAL_TIME_COMMUNICATION

        # Check file extensions
        path = request.path
        if b'.' in path:
            ext = path.split(b'.')[-1].lower()
            if ext in self.video_extensions:
                return ApplicationType.VIDEO
            if ext in self.text_extensions:
                return ApplicationType.TEXT

        # Check for large file downloads (Content-Length)
        headers = request.headers or {}
        if b'Content-Length' in headers:
            try:
                content_length = int(headers[b'Content-Length'][0])
                if content_length > 10 * 1024 * 1024:  # 10MB+ is considered large file
                    return ApplicationType.FILE_DOWNLOAD
            except (ValueError, IndexError):
                pass

        return ApplicationType.OTHER

    def classify_websocket_frame(self, frame: WebsocketFrame) -> ApplicationType:
        """Classify WebSocket traffic."""
        return ApplicationType.REAL_TIME_COMMUNICATION

    def classify_generic(self, data: memoryview, src_port: int, dst_port: int) -> ApplicationType:
        """Classify generic TCP traffic."""
        if src_port in self.real_time_ports or dst_port in self.real_time_ports:
            return ApplicationType.REAL_TIME_COMMUNICATION
        return ApplicationType.UNKNOWN

    def extract_sla_tag(self, request: HttpParser) -> SLATag:
        """Extract SLA tag from request headers."""
        headers = request.headers or {}
        if b'X-SLA-Tag' in headers:
            sla_tag = headers[b'X-SLA-Tag'][0].lower()
            if b'gold' in sla_tag:
                return SLATag.GOLD
            if b'silver' in sla_tag:
                return SLATag.SILVER
            if b'bronze' in sla_tag:
                return SLATag.BRONZE
        return SLATag.BRONZE  # Default to lowest priority

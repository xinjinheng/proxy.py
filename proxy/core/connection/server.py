# -*- coding: utf-8 -*-
"""
    proxy.py
    ~~~~~~~~
    ⚡⚡⚡ Fast, Lightweight, Pluggable, TLS interception capable proxy server focused on
    Network monitoring, controls & Application development, testing, debugging.

    :copyright: (c) 2013-present by Abhinav Singh and contributors.
    :license: BSD, see LICENSE for more details.
"""
import ssl
import time
from typing import Optional

from .types import tcpConnectionTypes
from .connection import TcpConnection, TcpConnectionUninitializedException
from ...common.types import HostPort, TcpOrTlsSocket
from ...common.utils import new_socket_connection
from ...common.constants import DEFAULT_SSL_CONTEXT_OPTIONS


class TcpServerConnection(TcpConnection):
    """A buffered server connection object."""

    def __init__(self, host: str, port: int, idle_timeout: float = 60.0) -> None:
        super().__init__(tcpConnectionTypes.SERVER)
        self._conn: Optional[TcpOrTlsSocket] = None
        self.addr: HostPort = (host, port)
        self.closed = True
        self.idle_timeout = idle_timeout
        self.last_activity_time = time.time()

    @property
    def connection(self) -> Optional[TcpOrTlsSocket]:
        return self._conn

    def connect(
            self, 
            addr: Optional[HostPort] = None,
            source_address: Optional[HostPort] = None,
    ) -> None:
        assert self._conn is None
        self._conn = new_socket_connection(
            addr or self.addr, source_address=source_address,
        )
        self.closed = False
        self.last_activity_time = time.time()

    def is_idle_timed_out(self) -> bool:
        """Check if the connection has been idle for too long."""
        if self.closed or not self.is_reusable():
            return False
        return time.time() - self.last_activity_time > self.idle_timeout

    def update_activity_time(self) -> None:
        """Update the last activity time of the connection."""
        self.last_activity_time = time.time()

    def wrap(
            self,
            hostname: Optional[str] = None,
            ca_file: Optional[str] = None,
            as_non_blocking: bool = False,
            ssl_timeout: float = 10.0,
            # Ref https://github.com/PyCQA/pylint/issues/3691
            verify_mode: ssl.VerifyMode = ssl.VerifyMode.CERT_REQUIRED,     # pylint: disable=E1101
    ) -> Optional[ssl.SSLSocket]:
        try:
            if self.connection is None:
                logger.error('Cannot wrap SSL: connection is not initialized')
                return None
            
            ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_file)
            ctx.options |= DEFAULT_SSL_CONTEXT_OPTIONS
            # pylint: disable=E1101
            ctx.check_hostname = (
                False if verify_mode == ssl.VerifyMode.CERT_NONE else hostname is not None
            )
            ctx.verify_mode = verify_mode
            
            self.connection.setblocking(True)
            # Set SSL handshake timeout
            self.connection.settimeout(ssl_timeout)
            ssl_socket = ctx.wrap_socket(
                self.connection,
                server_hostname=hostname,
            )
            self._conn = ssl_socket
            
            if as_non_blocking:
                ssl_socket.setblocking(False)
            
            # Restore the original timeout after successful handshake
            self.connection.settimeout(None)
            self.update_activity_time()
            
            return ssl_socket
        except Exception as e:
            logger.error('Failed to wrap SSL connection: %s' % str(e))
            return None

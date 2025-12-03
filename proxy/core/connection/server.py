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
import logging
from typing import Optional

from .types import tcpConnectionTypes
from .connection import TcpConnection, TcpConnectionUninitializedException
from ...common.types import HostPort, TcpOrTlsSocket
from ...common.utils import new_socket_connection
from ...common.constants import DEFAULT_SSL_CONTEXT_OPTIONS, DEFAULT_TIMEOUT, DEFAULT_SSL_HANDSHAKE_TIMEOUT
from ...common.exception_monitor import record_exception

logger = logging.getLogger(__name__)


class TcpServerConnection(TcpConnection):
    """A buffered server connection object with enhanced error handling and null pointer protection."""

    def __init__(self, host: str, port: int) -> None:
        super().__init__(tcpConnectionTypes.SERVER)
        self._conn: Optional[TcpOrTlsSocket] = None
        self.addr: HostPort = (host, port)
        self.closed = True
        self.last_activity_time = time.time()
        self.ssl_handshake_completed = False
        self._connection_error: Optional[Exception] = None

    @property
    def connection(self) -> Optional[TcpOrTlsSocket]:
        """Return connection object with null protection."""
        return self._conn
        
    @property
    def is_connected(self) -> bool:
        """Check if connection is valid and not closed."""
        return self._conn is not None and not self.closed and self._connection_error is None
        
    def _validate_connection(self) -> bool:
        """Validate connection state before any operation."""
        if self._conn is None:
            logger.warning("Connection not initialized")
            return False
        if self.closed:
            logger.warning("Connection is closed")
            return False
        if self._connection_error is not None:
            logger.warning("Connection has error: %s", str(self._connection_error))
            return False
        return True
        
    def is_idle(self, idle_timeout: float) -> bool:
        """Check if connection is idle beyond specified timeout."""
        return time.time() - self.last_activity_time > idle_timeout
        
    def reset_activity_timer(self) -> None:
        """Reset the last activity timer."""
        self.last_activity_time = time.time()

    def connect(
            self, 
            addr: Optional[HostPort] = None,
            source_address: Optional[HostPort] = None,
            timeout: Optional[float] = None,
    ) -> Tuple[bool, Optional[Exception]]:
        """Connects to upstream server with enhanced error handling and null protection."""
        if self._conn is not None:
            logger.warning("Connection already exists, closing existing connection first")
            self.close()
            
        try:
            self._conn = new_socket_connection(
                addr or self.addr, 
                source_address=source_address,
                timeout=timeout or DEFAULT_TIMEOUT
            )
            self.closed = False
            self.last_activity_time = time.time()
            self._connection_error = None
            logger.debug("Successfully connected to %s", addr or self.addr)
            return True, None
        except Exception as e:
            error_msg = f"Connection failed to {addr or self.addr}: {str(e)}"
            logger.warning(error_msg)
            self._connection_error = e
            record_exception("ConnectionError", {"address": addr or self.addr, "error": str(e)})
            return False, e

    def wrap(
            self,
            hostname: Optional[str] = None,
            ca_file: Optional[str] = None,
            as_non_blocking: bool = False,
            # Ref https://github.com/PyCQA/pylint/issues/3691
            verify_mode: ssl.VerifyMode = ssl.VerifyMode.CERT_REQUIRED,     # pylint: disable=E1101
            handshake_timeout: Optional[float] = None,
    ) -> Tuple[bool, Optional[str]]:
        """Wrap socket with SSL with enhanced error handling, timeout, and null protection."""
        if not self._validate_connection():
            error_msg = "Cannot wrap SSL: invalid connection state"
            logger.error(error_msg)
            record_exception("SSLWrapError", {"error": error_msg})
            return False, error_msg
            
        try:
            # Set SSL handshake timeout
            timeout = handshake_timeout or DEFAULT_SSL_HANDSHAKE_TIMEOUT
            self.connection.settimeout(timeout)
            
            ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_file)
            ctx.options |= DEFAULT_SSL_CONTEXT_OPTIONS
            # pylint: disable=E1101
            ctx.check_hostname = (
                False if verify_mode == ssl.VerifyMode.CERT_NONE else hostname is not None
            )
            ctx.verify_mode = verify_mode
            
            self.connection.setblocking(True)
            self._conn = ctx.wrap_socket(
                self.connection,
                server_hostname=hostname,
            )
            
            self.ssl_handshake_completed = True
            self.last_activity_time = time.time()
            
            if as_non_blocking:
                self.connection.setblocking(False)
            else:
                # Reset to regular timeout after handshake
                self.connection.settimeout(DEFAULT_TIMEOUT)
            
            logger.debug("Successfully wrapped SSL for hostname: %s", hostname)
            return True, None
        except ssl.SSLError as e:
            error_msg = f"SSL handshake failed: {str(e)}"
            logger.warning(error_msg)
            self._connection_error = e
            record_exception("SSLHandshakeError", {"hostname": hostname, "error": str(e)})
            return False, error_msg
        except TimeoutError:
            error_msg = f"SSL handshake timeout after {timeout}s"
            logger.warning(error_msg)
            self._connection_error = TimeoutError(error_msg)
            record_exception("SSLHandshakeTimeout", {"hostname": hostname, "timeout": timeout})
            return False, error_msg
        except Exception as e:
            error_msg = f"Unexpected error during SSL wrap: {str(e)}"
            logger.error(error_msg, exc_info=True)
            self._connection_error = e
            record_exception("UnexpectedSSLWrapError", {"hostname": hostname, "error": str(e)})
            return False, error_msg
    
    def read(self, buffer_size: int = 8192) -> Optional[bytes]:
        """Read data from connection with enhanced error handling and null protection."""
        if not self._validate_connection():
            return None
            
        try:
            data = self.connection.recv(buffer_size)
            if data:
                self.last_activity_time = time.time()
                logger.debug("Read %d bytes from connection", len(data))
                return data
            else:
                # Connection closed by peer
                logger.debug("Connection closed by peer during read")
                self.close()
                return None
        except ssl.SSLError as e:
            error_msg = f"SSL read error: {str(e)}"
            logger.warning(error_msg)
            self._connection_error = e
            record_exception("SSLReadError", {"error": str(e)})
            self.close()
            return None
        except TimeoutError:
            error_msg = "Read operation timed out"
            logger.warning(error_msg)
            self._connection_error = TimeoutError(error_msg)
            record_exception("ReadTimeout", {"error": error_msg})
            return None
        except ConnectionResetError:
            error_msg = "Connection reset by peer during read"
            logger.warning(error_msg)
            self._connection_error = ConnectionResetError(error_msg)
            record_exception("ConnectionReset", {"error": error_msg})
            self.close()
            return None
        except OSError as e:
            error_msg = f"OS error during read: {str(e)}"
            logger.warning(error_msg)
            self._connection_error = e
            record_exception("OSReadError", {"error": str(e)})
            self.close()
            return None
        except Exception as e:
            error_msg = f"Unexpected error during read: {str(e)}"
            logger.error(error_msg, exc_info=True)
            self._connection_error = e
            record_exception("UnexpectedReadError", {"error": str(e)})
            self.close()
            return None
    
    def write(self, data: bytes) -> Optional[int]:
        """Write data to connection with enhanced error handling and null protection."""
        if not self._validate_connection():
            return None
            
        try:
            bytes_written = self.connection.send(data)
            self.last_activity_time = time.time()
            logger.debug("Wrote %d bytes to connection", bytes_written)
            return bytes_written
        except ssl.SSLError as e:
            error_msg = f"SSL write error: {str(e)}"
            logger.warning(error_msg)
            self._connection_error = e
            record_exception("SSLWriteError", {"error": str(e)})
            self.close()
            return None
        except TimeoutError:
            error_msg = "Write operation timed out"
            logger.warning(error_msg)
            self._connection_error = TimeoutError(error_msg)
            record_exception("WriteTimeout", {"error": error_msg})
            self.close()
            return None
        except ConnectionResetError:
            error_msg = "Connection reset by peer during write"
            logger.warning(error_msg)
            self._connection_error = ConnectionResetError(error_msg)
            record_exception("ConnectionReset", {"error": error_msg})
            self.close()
            return None
        except BrokenPipeError:
            error_msg = "Broken pipe during write"
            logger.warning(error_msg)
            self._connection_error = BrokenPipeError(error_msg)
            record_exception("BrokenPipe", {"error": error_msg})
            self.close()
            return None
        except OSError as e:
            error_msg = f"OS error during write: {str(e)}"
            logger.warning(error_msg)
            self._connection_error = e
            record_exception("OSWriteError", {"error": str(e)})
            self.close()
            return None
        except Exception as e:
            error_msg = f"Unexpected error during write: {str(e)}"
            logger.error(error_msg, exc_info=True)
            self._connection_error = e
            record_exception("UnexpectedWriteError", {"error": str(e)})
            self.close()
            return None
    
    def close(self) -> None:
        """Close connection with enhanced error handling and resource cleanup."""
        if self.closed:
            return
            
        try:
            if self._conn is not None:
                # Shutdown socket to ensure all data is sent/received
                try:
                    self._conn.shutdown(ssl.SHUT_RDWR)
                except (OSError, ssl.SSLError):
                    # Ignore errors during shutdown (socket might already be closed)
                    pass
                
                # Close the socket
                self._conn.close()
                logger.debug("Connection closed successfully")
        except Exception as e:
            logger.warning("Error during connection close: %s", str(e))
        finally:
            self._conn = None
            self.closed = True
            self.ssl_handshake_completed = False
            self._connection_error = None
    
    def set_timeout(self, timeout: float) -> None:
        """Set connection timeout with null protection."""
        if self._validate_connection():
            try:
                self.connection.settimeout(timeout)
                logger.debug("Set connection timeout to %.2f seconds", timeout)
            except Exception as e:
                logger.warning("Failed to set connection timeout: %s", str(e))
                self._connection_error = e
    
    def fileno(self) -> Optional[int]:
        """Get file descriptor with null protection."""
        if self._conn is not None:
            try:
                return self._conn.fileno()
            except Exception as e:
                logger.warning("Failed to get file descriptor: %s", str(e))
                self._connection_error = e
        return None

# -*- coding: utf-8 -*-
"""
    proxy.py
    ~~~~~~~~
    ⚡⚡⚡ Fast, Lightweight, Pluggable, TLS interception capable proxy server focused on
    Network monitoring, controls & Application development, testing, debugging.

    :copyright: (c) 2013-present by Abhinav Singh and contributors.
    :license: BSD, see LICENSE for more details.

    .. spelling::

       http
       reusability
"""
import os
import ssl
import time
import errno
import socket
import logging
import threading
import subprocess
from typing import Any, Dict, List, Union, Optional

from .plugin import HttpProxyBasePlugin
from ..parser import HttpParser, httpParserTypes, httpParserStates
from ..plugin import HttpProtocolHandlerPlugin
from ..headers import httpHeaders
from ..methods import httpMethods
from ..exception import HttpProtocolException, ProxyConnectionFailed
from ..protocols import httpProtocols
from ..responses import PROXY_TUNNEL_ESTABLISHED_RESPONSE_PKT
from ...common.pki import gen_csr, sign_csr, gen_public_key
from ...core.event import eventNames
from ...common.flag import flags
from ...common.types import Readables, Writables, Descriptors
from ...common.utils import text_, cert_der_to_dict
from ...core.connection import (
    TcpServerConnection, TcpConnectionUninitializedException,
)
from ...common.constants import (
    COMMA, DEFAULT_CA_FILE, PLUGIN_PROXY_AUTH, DEFAULT_CA_CERT_DIR,
    DEFAULT_CA_KEY_FILE, DEFAULT_CA_CERT_FILE, DEFAULT_DISABLE_HEADERS,
    PROXY_AGENT_HEADER_VALUE, DEFAULT_DISABLE_HTTP_PROXY,
    DEFAULT_CA_SIGNING_KEY_FILE, DEFAULT_INSECURE_TLS_INTERCEPTION,
    DEFAULT_HTTP_PROXY_ACCESS_LOG_FORMAT,
    DEFAULT_HTTPS_PROXY_ACCESS_LOG_FORMAT,
)


logger = logging.getLogger(__name__)


flags.add_argument(
    '--disable-http-proxy',
    action='store_true',
    default=DEFAULT_DISABLE_HTTP_PROXY,
    help='Default: False.  Whether to disable proxy.HttpProxyPlugin.',
)

flags.add_argument(
    '--disable-headers',
    type=str,
    default=COMMA.join(DEFAULT_DISABLE_HEADERS),
    help='Default: None.  Comma separated list of headers to remove before '
    'dispatching client request to upstream server.',
)

flags.add_argument(
    '--ca-key-file',
    type=str,
    default=DEFAULT_CA_KEY_FILE,
    help='Default: None. CA key to use for signing dynamically generated '
    'HTTPS certificates.  If used, must also pass --ca-cert-file and --ca-signing-key-file',
)

flags.add_argument(
    '--insecure-tls-interception',
    action='store_true',
    default=DEFAULT_INSECURE_TLS_INTERCEPTION,
    help='Default: False. Disables certificate verification',
)

flags.add_argument(
    '--ca-cert-dir',
    type=str,
    default=DEFAULT_CA_CERT_DIR,
    help='Default: ~/.proxy/certificates. Directory to store dynamically generated certificates. '
    'Also see --ca-key-file, --ca-cert-file and --ca-signing-key-file',
)

flags.add_argument(
    '--ca-cert-file',
    type=str,
    default=DEFAULT_CA_CERT_FILE,
    help='Default: None. Signing certificate to use for signing dynamically generated '
    'HTTPS certificates.  If used, must also pass --ca-key-file and --ca-signing-key-file',
)

flags.add_argument(
    '--ca-file',
    type=str,
    default=str(DEFAULT_CA_FILE),
    help='Default: ' + str(DEFAULT_CA_FILE) +
    '. Provide path to custom CA bundle for peer certificate verification',
)

flags.add_argument(
    '--ca-signing-key-file',
    type=str,
    default=DEFAULT_CA_SIGNING_KEY_FILE,
    help='Default: None. CA signing key to use for dynamic generation of '
    'HTTPS certificates.  If used, must also pass --ca-key-file and --ca-cert-file',
)

flags.add_argument(
    '--auth-plugin',
    type=str,
    default=PLUGIN_PROXY_AUTH,
    help='Default: ' + PLUGIN_PROXY_AUTH + '.  ' +
    'Auth plugin to use instead of default basic auth plugin.',
)


class HttpProxyPlugin(HttpProtocolHandlerPlugin):
    """HttpProtocolHandler plugin which implements HttpProxy specifications."""

    # Used to synchronization during certificate generation and
    # connection pool operations.
    lock = threading.Lock()

    def __init__(
            self,
            *args: Any, **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self.start_time: float = time.time()
        self.upstream: Optional[TcpServerConnection] = None
        self.response: HttpParser = HttpParser(httpParserTypes.RESPONSE_PARSER)
        self.pipeline_request: Optional[HttpParser] = None
        self.pipeline_response: Optional[HttpParser] = None

        self.plugins: Dict[str, HttpProxyBasePlugin] = {}
        if b'HttpProxyBasePlugin' in self.flags.plugins:
            for klass in self.flags.plugins[b'HttpProxyBasePlugin']:
                instance: HttpProxyBasePlugin = klass(
                    self.uid,
                    self.flags,
                    self.client,
                    self.event_queue,
                    self.upstream_conn_pool,
                )
                self.plugins[instance.name()] = instance

    @staticmethod
    def protocols() -> List[int]:
        return [httpProtocols.HTTP_PROXY]

    async def get_descriptors(self) -> Descriptors:
        """Get file descriptors with enhanced error handling and null protection."""
        r: List[int] = []
        w: List[int] = []
        
        try:
            # Add upstream descriptors with null protection
            if self.upstream and not self.upstream.closed:
                try:
                    fileno = self.upstream.fileno()
                    if fileno is not None:
                        r.append(fileno)
                        if self.upstream.has_buffer():
                            w.append(fileno)
                except Exception as e:
                    logger.warning("Failed to get upstream file descriptor: %s", str(e))
                    record_exception("DescriptorError", {"error": str(e), "component": "upstream"})
            
            # Add plugin descriptors with error handling
            for plugin_name, plugin in self.plugins.items():
                try:
                    plugin_read_desc, plugin_write_desc = await plugin.get_descriptors()
                    r.extend(plugin_read_desc)
                    w.extend(plugin_write_desc)
                except Exception as e:
                    logger.warning("Plugin %s failed to get descriptors: %s", plugin_name, str(e))
                    record_exception("PluginDescriptorError", {"plugin": plugin_name, "error": str(e)})
            
            return r, w
        except Exception as e:
            logger.error("Unexpected error in get_descriptors: %s", str(e), exc_info=True)
            record_exception("UnexpectedDescriptorError", {"error": str(e)})
            return [], []

    async def write_to_descriptors(self, w: Writables) -> bool:
        """Write to descriptors with enhanced error handling and null protection."""
        try:
            # Handle plugin write operations
            if not self.upstream or self.upstream.closed:
                for plugin_name, plugin in self.plugins.items():
                    try:
                        teardown = await plugin.write_to_descriptors(w)
                        if teardown:
                            return True
                    except Exception as e:
                        logger.warning("Plugin %s failed in write_to_descriptors: %s", plugin_name, str(e))
                        record_exception("PluginWriteError", {"plugin": plugin_name, "error": str(e)})
                return False
            
            # Check if upstream is in writable descriptors
            upstream_fileno = self.upstream.fileno()
            if upstream_fileno is None or upstream_fileno not in w:
                return False
            
            # Flush upstream buffer
            if self.upstream.has_buffer():
                logger.debug('Server is write ready, flushing...')
                try:
                    self.upstream.flush(self.flags.max_sendbuf_size)
                except ssl.SSLWantWriteError:
                    logger.debug('SSLWantWriteError while flushing to server, will retry')
                    return False
                except BrokenPipeError:
                    logger.warning('BrokenPipeError when flushing buffer for server')
                    record_exception("UpstreamBrokenPipe", {"error": "Broken pipe during flush"})
                    return self._close_and_release()
                except OSError as e:
                    logger.exception('OSError when flushing buffer to server', exc_info=e)
                    record_exception("UpstreamOSError", {"error": str(e), "errno": e.errno})
                    return self._close_and_release()
                except Exception as e:
                    logger.error('Unexpected error when flushing buffer to server', exc_info=True)
                    record_exception("UnexpectedUpstreamWriteError", {"error": str(e)})
                    return self._close_and_release()
            
            return False
        except Exception as e:
            logger.error('Unexpected error in write_to_descriptors: %s', str(e), exc_info=True)
            record_exception("UnexpectedWriteDescriptorsError", {"error": str(e)})
            return self._close_and_release()

    async def read_from_descriptors(self, r: Readables) -> bool:
        """Read from descriptors with enhanced error handling and null protection."""
        try:
            # Handle plugin read operations
            if not self.upstream or self.upstream.closed:
                for plugin_name, plugin in self.plugins.items():
                    try:
                        teardown = await plugin.read_from_descriptors(r)
                        if teardown:
                            return True
                    except Exception as e:
                        logger.warning("Plugin %s failed in read_from_descriptors: %s", plugin_name, str(e))
                        record_exception("PluginReadError", {"plugin": plugin_name, "error": str(e)})
                return False
            
            # Check if upstream is in readable descriptors
            upstream_fileno = self.upstream.fileno()
            if upstream_fileno is None or upstream_fileno not in r:
                return False
            
            # Read from upstream
            logger.debug('Server is read ready, receiving...')
            try:
                raw = self.upstream.read(self.flags.server_recvbuf_size)
            except TimeoutError as e:
                logger.warning('%s:%d timed out on recv', *self.upstream.addr)
                record_exception("UpstreamReadTimeout", {"host": self.upstream.addr[0], "port": self.upstream.addr[1]})
                return self._close_and_release()
            except ssl.SSLWantReadError:
                logger.debug('SSLWantReadError encountered while reading from server, will retry')
                return False
            except OSError as e:
                if e.errno == errno.EHOSTUNREACH:
                    logger.warning('%s:%d unreachable on recv', *self.upstream.addr)
                    record_exception("UpstreamUnreachable", {"host": self.upstream.addr[0], "port": self.upstream.addr[1]})
                elif e.errno == errno.ECONNRESET:
                    logger.warning('Connection reset by upstream: %s:%d', *self.upstream.addr)
                    record_exception("UpstreamConnectionReset", {"host": self.upstream.addr[0], "port": self.upstream.addr[1]})
                else:
                    logger.warning('Exception while receiving from %s connection#%d with reason %r',
                                self.upstream.tag, upstream_fileno, e)
                    record_exception("UpstreamOSError", {"error": str(e), "errno": e.errno})
                return self._close_and_release()
            except Exception as e:
                logger.error('Unexpected error while reading from upstream', exc_info=True)
                record_exception("UnexpectedUpstreamReadError", {"error": str(e)})
                return self._close_and_release()
            
            # Handle closed connection
            if raw is None:
                logger.debug('Server closed connection, tearing down...')
                record_exception("UpstreamConnectionClosed", {"host": self.upstream.addr[0], "port": self.upstream.addr[1]})
                return self._close_and_release()
            
            # Process raw data through plugins
            processed_raw = raw
            for plugin_name, plugin in self.plugins.items():
                try:
                    processed_raw = plugin.handle_upstream_chunk(processed_raw)
                    if processed_raw is None:
                        break
                except Exception as e:
                    logger.warning("Plugin %s failed to handle upstream chunk: %s", plugin_name, str(e))
                    record_exception("PluginHandleChunkError", {"plugin": plugin_name, "error": str(e)})
                    processed_raw = None
                    break
            
            # Queue processed data for client
            if processed_raw is not None:
                try:
                    # Parse response if needed
                    if not self.request.is_https_tunnel or self._tls_intercept_enabled:
                        if self.response.is_complete:
                            self.handle_pipeline_response(processed_raw)
                        else:
                            self.response.parse(processed_raw)
                            self.emit_response_events(len(processed_raw))
                    else:
                        self.response.total_size += len(processed_raw)
                    
                    # Queue data for client
                    self.client.queue(processed_raw)
                except Exception as e:
                    logger.error('Failed to process or queue upstream data', exc_info=True)
                    record_exception("DataProcessingError", {"error": str(e)})
                    return self._close_and_release()
            
            return False
        except Exception as e:
            logger.error('Unexpected error in read_from_descriptors: %s', str(e), exc_info=True)
            record_exception("UnexpectedReadDescriptorsError", {"error": str(e)})
            return self._close_and_release()

    def on_client_connection_close(self) -> None:
        context = {
            'client_ip': None if not self.client.addr else self.client.addr[0],
            'client_port': None if not self.client.addr else self.client.addr[1],
            'server_host': text_(self.upstream.addr[0] if self.upstream else None),
            'server_port': text_(self.upstream.addr[1] if self.upstream else None),
            'connection_time_ms': '%.2f' % ((time.time() - self.start_time) * 1000),
            # Request
            'request_method': text_(self.request.method),
            'request_path': text_(self.request.path),
            'request_bytes': text_(self.request.total_size),
            'request_ua': text_(self.request.header(b'user-agent'))
            if self.request.has_header(b'user-agent')
            else None,
            'request_version': text_(self.request.version),
            # Response
            'response_bytes': self.response.total_size,
            'response_code': text_(self.response.code),
            'response_reason': text_(self.response.reason),
        }
        if self.flags.enable_proxy_protocol:
            assert self.request.protocol and self.request.protocol.family
            context.update({
                'protocol': {
                    'family': text_(self.request.protocol.family),
                },
            })
            if self.request.protocol.source:
                context.update({
                    'protocol': {
                        'source_ip': text_(self.request.protocol.source[0]),
                        'source_port': self.request.protocol.source[1],
                    },
                })
            if self.request.protocol.destination:
                context.update({
                    'protocol': {
                        'destination_ip': text_(self.request.protocol.destination[0]),
                        'destination_port': self.request.protocol.destination[1],
                    },
                })

        log_handled = False
        for plugin in self.plugins.values():
            ctx = plugin.on_access_log(context)
            if ctx is None:
                log_handled = True
                break
            context = ctx
        if not log_handled:
            self.access_log(context)

        # Note that, server instance was initialized
        # but not necessarily the connection object exists.
        #
        # Unfortunately this is still being called when an upstream
        # server connection was never established.  This is done currently
        # to assist proxy pool plugin to close its upstream proxy connections.
        #
        # In short, treat on_upstream_connection_close as on_client_connection_close
        # equivalent within proxy plugins.
        #
        # Invoke plugin.on_upstream_connection_close
        for plugin in self.plugins.values():
            plugin.on_upstream_connection_close()

        # If server was never initialized or was _close_and_release
        if self.upstream is None:
            return

        if self.flags.enable_conn_pool:
            assert self.upstream_conn_pool
            # Release the connection for reusability
            with self.lock:
                self.upstream_conn_pool.release(self.upstream)
            return

        try:
            try:
                self.upstream.connection.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            finally:
                # TODO: Unwrap if wrapped before close?
                self.upstream.close()
        except TcpConnectionUninitializedException:
            pass
        finally:
            logger.debug(
                'Closed server connection, has buffer %s' %
                self.upstream.has_buffer(),
            )

    def access_log(self, log_attrs: Dict[str, Any]) -> None:
        access_log_format = DEFAULT_HTTPS_PROXY_ACCESS_LOG_FORMAT
        if not self.request.is_https_tunnel:
            access_log_format = DEFAULT_HTTP_PROXY_ACCESS_LOG_FORMAT
        logger.info(access_log_format.format_map(log_attrs))

    def on_response_chunk(self, chunk: List[memoryview]) -> List[memoryview]:
        # TODO: Allow to output multiple access_log lines
        # for each request over a pipelined HTTP connection (not for HTTPS).
        # However, this must also be accompanied by resetting both request
        # and response objects.
        #
        # if not self.request.is_https_tunnel and \
        #         self.response.is_complete:
        #     self.access_log()
        return chunk

    # Can return None to tear down connection
    def on_client_data(self, raw: memoryview) -> None:
        """Handle client data with enhanced error handling and null protection."""
        try:
            # Validate input
            if raw is None:
                logger.warning("Received None raw data from client")
                return
            
            # Handle case when upstream is not available
            if not self.upstream or self.upstream.closed:
                processed_raw = raw
                for plugin_name, plugin in self.plugins.items():
                    try:
                        processed_raw = plugin.handle_client_data(processed_raw)
                        if processed_raw is None:
                            return
                    except Exception as e:
                        logger.warning("Plugin %s failed to handle client data: %s", plugin_name, str(e))
                        record_exception("PluginHandleClientDataError", {"plugin": plugin_name, "error": str(e)})
                        return
                return
            
            # Handle pipeline requests
            if self.request.is_complete and (
                not self.request.is_https_tunnel or self._tls_intercept_enabled
            ):
                try:
                    if self.pipeline_request is not None and \
                            self.pipeline_request.is_connection_upgrade:
                        # Previous pipelined request was a WebSocket upgrade
                        self.upstream.queue(raw)
                        return
                    
                    # Create new pipeline request if needed
                    if self.pipeline_request is None:
                        self.pipeline_request = HttpParser(
                            httpParserTypes.REQUEST_PARSER,
                        )
                    
                    # Parse pipeline request
                    self.pipeline_request.parse(raw)
                    
                    # Process complete pipeline request
                    if self.pipeline_request.is_complete:
                        # Process through plugins
                        for plugin_name, plugin in self.plugins.items():
                            try:
                                processed_request = plugin.handle_client_request(self.pipeline_request)
                                if processed_request is None:
                                    return
                                self.pipeline_request = processed_request
                            except Exception as e:
                                logger.warning("Plugin %s failed to handle client request: %s", plugin_name, str(e))
                                record_exception("PluginHandleClientRequestError", {"plugin": plugin_name, "error": str(e)})
                                return
                        
                        # Queue request to upstream
                        try:
                            request_data = memoryview(self.pipeline_request.build())
                            self.upstream.queue(request_data)
                            
                            # Reset pipeline request if not upgrade
                            if not self.pipeline_request.is_connection_upgrade:
                                self.pipeline_request = None
                        except Exception as e:
                            logger.error("Failed to build or queue pipeline request", exc_info=True)
                            record_exception("PipelineRequestError", {"error": str(e)})
                            self._close_and_release()
                            return
                except Exception as e:
                    logger.error("Failed to process pipeline request", exc_info=True)
                    record_exception("PipelineProcessingError", {"error": str(e)})
                    self._close_and_release()
                    return
            else:
                # Queue data directly for upstream
                try:
                    self.upstream.queue(raw)
                except Exception as e:
                    logger.error("Failed to queue data to upstream", exc_info=True)
                    record_exception("UpstreamQueueError", {"error": str(e)})
                    self._close_and_release()
                    return
        except Exception as e:
            logger.error('Unexpected error in on_client_data: %s', str(e), exc_info=True)
            record_exception("UnexpectedClientDataError", {"error": str(e)})
            self._close_and_release()
            return

    @property
    def _tls_intercept_enabled(self) -> bool:
        do_intercept = self.tls_interception_enabled
        if not do_intercept:
            return do_intercept
        # If enabled by flags, check if a plugin wants us to bypass
        # interception for this particular request
        for plugin in self.plugins.values():
            do_intercept = plugin.do_intercept(self.request)
            # A plugin requested to not intercept the request
            if do_intercept is False:
                break
        return do_intercept

    def on_request_complete(self) -> Union[socket.socket, bool]:
        """处理请求完成事件，添加完善的异常处理和输入验证"""
        try:
            # 输入验证
            if not self.request:
                logger.error('Request object is None in on_request_complete')
                record_exception('on_request_complete_error', {
                    'client_address': self.client.addr if hasattr(self.client, 'addr') else 'unknown',
                    'error': 'Request object is None'
                })
                return False

            self.emit_request_complete()

            # Invoke plugin.before_upstream_connection
            #
            # before_upstream_connection can:
            # 1) Raise HttpRequestRejected exception to reject the connection
            # 2) return None to continue without establishing an upstream server connection
            #    e.g. for scenarios when plugins want to return response from cache, or,
            #    via out-of-band over the network request.
            do_connect = True
            for plugin in self.plugins.values():
                try:
                    r = plugin.before_upstream_connection(self.request)
                    if r is None:
                        do_connect = False
                        break
                    self.request = r
                except Exception as e:
                    logger.error('Error in plugin.before_upstream_connection: %s', str(e))
                    logger.debug('Exception details: %s', traceback.format_exc())
                    record_exception('plugin_before_upstream_error', {
                        'plugin_name': plugin.__class__.__name__,
                        'client_address': self.client.addr if hasattr(self.client, 'addr') else 'unknown',
                        'error': str(e),
                        'traceback': traceback.format_exc()
                    })
                    # 插件错误时继续处理，但记录错误
                    continue

            # Connect to upstream
            if do_connect:
                try:
                    self.connect_upstream()
                except Exception as e:
                    logger.error('Error connecting to upstream: %s', str(e))
                    logger.debug('Exception details: %s', traceback.format_exc())
                    record_exception('upstream_connection_error', {
                        'client_address': self.client.addr if hasattr(self.client, 'addr') else 'unknown',
                        'error': str(e),
                        'traceback': traceback.format_exc()
                    })
                    # 连接失败时尝试关闭并释放资源
                    self._close_and_release()
                    return False

            # Invoke plugin.handle_client_request
            for plugin in self.plugins.values():
                try:
                    assert self.request is not None
                    r = plugin.handle_client_request(self.request)
                    if r is not None:
                        self.request = r
                    else:
                        return False
                except Exception as e:
                    logger.error('Error in plugin.handle_client_request: %s', str(e))
                    logger.debug('Exception details: %s', traceback.format_exc())
                    record_exception('plugin_handle_request_error', {
                        'plugin_name': plugin.__class__.__name__,
                        'client_address': self.client.addr if hasattr(self.client, 'addr') else 'unknown',
                        'error': str(e),
                        'traceback': traceback.format_exc()
                    })
                    # 插件错误时继续处理，但记录错误
                    continue

            # For https requests, respond back with tunnel established response.
            # Optionally, setup interceptor if TLS interception is enabled.
            if self.upstream:
                try:
                    if self.request.is_https_tunnel:
                        self.client.queue(PROXY_TUNNEL_ESTABLISHED_RESPONSE_PKT)
                        if self._tls_intercept_enabled:
                            return self.intercept()
                    # If an upstream server connection was established for http request,
                    # queue the request for upstream server.
                    else:
                        # - proxy-connection header is a mistake, it doesn't seem to be
                        #   officially documented in any specification, drop it.
                        # - proxy-authorization is of no use for upstream, remove it.
                        self.request.del_headers(
                            [
                                httpHeaders.PROXY_AUTHORIZATION,
                                httpHeaders.PROXY_CONNECTION,
                            ],
                        )
                        # - For HTTP/1.0, connection header defaults to close
                        # - For HTTP/1.1, connection header defaults to keep-alive
                        # Respect headers sent by client instead of manipulating
                        # Connection or Keep-Alive header.  However, note that per
                        # https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Connection
                        # connection headers are meant for communication between client and
                        # first intercepting proxy.
                        self.request.add_headers(
                            [(b'Via', b'1.1 %s' % PROXY_AGENT_HEADER_VALUE)],
                        )
                        # Disable args.disable_headers before dispatching to upstream
                        self.upstream.queue(
                            memoryview(
                                self.request.build(
                                    disable_headers=self.flags.disable_headers,
                                ),
                            ),
                        )
                except Exception as e:
                    logger.error('Error processing request after upstream connection: %s', str(e))
                    logger.debug('Exception details: %s', traceback.format_exc())
                    record_exception('request_processing_error', {
                        'client_address': self.client.addr if hasattr(self.client, 'addr') else 'unknown',
                        'upstream_address': self.upstream.addr if hasattr(self.upstream, 'addr') else 'unknown',
                        'error': str(e),
                        'traceback': traceback.format_exc()
                    })
                    # 处理失败时尝试关闭并释放资源
                    self._close_and_release()
                    return False
        except Exception as e:
            logger.critical('Unhandled exception in on_request_complete: %s', str(e))
            logger.debug('Exception details: %s', traceback.format_exc())
            record_exception('on_request_complete_unhandled', {
                'client_address': self.client.addr if hasattr(self.client, 'addr') else 'unknown',
                'error': str(e),
                'traceback': traceback.format_exc()
            })
            # 发生未处理异常时关闭并释放资源
            self._close_and_release()
            return False
        return False

    def handle_pipeline_response(self, raw: memoryview) -> None:
        if self.pipeline_response is None:
            self.pipeline_response = HttpParser(
                httpParserTypes.RESPONSE_PARSER,
            )
        self.pipeline_response.parse(raw)
        if self.pipeline_response.is_complete:
            self.pipeline_response = None

    def connect_upstream(self) -> None:
        """Connect to upstream with enhanced error handling and null protection."""
        host, port = self.request.host, self.request.port
        
        # Validate host and port
        if not host or not port:
            error_msg = 'Both host and port must exist for upstream connection'
            logger.error(error_msg)
            record_exception("InvalidUpstreamError", {"error": error_msg})
            raise HttpProtocolException(error_msg)
        
        host_str = text_(host)
        port_int = int(port)
        
        try:
            # Resolve DNS through plugins
            upstream_ip, source_addr = None, None
            for plugin_name, plugin in self.plugins.items():
                try:
                    upstream_ip, source_addr = plugin.resolve_dns(host_str, port_int)
                    if upstream_ip or source_addr:
                        break
                except Exception as e:
                    logger.warning("Plugin %s failed to resolve DNS: %s", plugin_name, str(e))
                    record_exception("PluginDNSResolutionError", {"plugin": plugin_name, "error": str(e)})
            
            logger.debug('Connecting to upstream %s:%d', host_str, port_int)
            
            # Acquire connection from pool or create new
            if self.flags.enable_conn_pool:
                if not self.upstream_conn_pool:
                    error_msg = 'Connection pool is not initialized'
                    logger.error(error_msg)
                    record_exception("ConnPoolNotInitialized", {"error": error_msg})
                    raise ProxyConnectionFailed(host_str, port_int, error_msg)
                
                with self.lock:
                    try:
                        created, self.upstream = self.upstream_conn_pool.acquire((host_str, port_int))
                    except Exception as e:
                        logger.error('Failed to acquire connection from pool: %s', str(e))
                        record_exception("ConnPoolAcquireError", {"error": str(e)})
                        raise ProxyConnectionFailed(host_str, port_int, f"Connection pool error: {str(e)}") from e
            else:
                # Create new TCP connection
                try:
                    self.upstream = TcpServerConnection(host_str, port_int)
                    created = True
                    
                    # Connect with optional overrides
                    connect_addr = (upstream_ip, port_int) if upstream_ip else None
                    self.upstream.connect(addr=connect_addr, source_address=source_addr)
                    self.upstream.set_timeout(self.flags.server_recv_timeout or DEFAULT_TIMEOUT)
                    self.upstream.connection.setblocking(False)
                except Exception as e:
                    logger.error('Failed to create or connect upstream connection: %s', str(e))
                    record_exception("UpstreamConnectionError", {"error": str(e)})
                    if self.upstream:
                        self.upstream.close()
                    raise ProxyConnectionFailed(host_str, port_int, f"Connection error: {str(e)}") from e
            
            # Log connection status
            if not created:
                logger.info('Reusing connection to upstream %s:%d', host_str, port_int)
            else:
                logger.debug('Connected to upstream %s:%d', host_str, port_int)
                
        except Exception as e:
            # Cleanup and re-raise with proper exception
            logger.warning('Unable to connect with upstream %s:%d due to %s', host_str, port_int, str(e))
            
            # Release connection back to pool if needed
            if self.flags.enable_conn_pool and self.upstream and self.upstream_conn_pool:
                try:
                    with self.lock:
                        self.upstream_conn_pool.release(self.upstream)
                except Exception as release_e:
                    logger.warning('Failed to release connection back to pool: %s', str(release_e))
                    record_exception("ConnPoolReleaseError", {"error": str(release_e)})
            
            # Close connection if we created it
            elif not self.flags.enable_conn_pool and self.upstream:
                self.upstream.close()
            
            # Reset upstream reference
            self.upstream = None
            
            # Record exception and re-raise
            record_exception("UpstreamConnectFailed", {"host": host_str, "port": port_int, "error": str(e)})
            raise ProxyConnectionFailed(host_str, port_int, repr(e)) from e

    #
    # Interceptor related methods
    #

    def gen_ca_signed_certificate(
            self, cert_file_path: str, certificate: Dict[str, Any],
    ) -> None:
        '''CA signing key (default) is used for generating a public key
        for common_name, if one already doesn't exist.  Using generated
        public key a CSR request is generated, which is then signed by
        CA key and secret.  Again this process only happen if signed
        certificate doesn't already exist.

        returns signed certificate path.'''
        assert(
            self.request.host and self.flags.ca_cert_dir and self.flags.ca_signing_key_file and
            self.flags.ca_key_file and self.flags.ca_cert_file
        )

        upstream_subject = {s[0][0]: s[0][1] for s in certificate['subject']}
        public_key_path = os.path.join(
            self.flags.ca_cert_dir,
            '{0}.{1}'.format(text_(self.request.host), 'pub'),
        )
        private_key_path = self.flags.ca_signing_key_file
        private_key_password = ''

        # Build certificate subject
        keys = {
            'CN': 'commonName',
            'C': 'countryName',
            'ST': 'stateOrProvinceName',
            'L': 'localityName',
            'O': 'organizationName',
            'OU': 'organizationalUnitName',
        }
        subject = ''
        for key in keys:
            if upstream_subject.get(keys[key], None):
                subject += '/{0}={1}'.format(
                    key,
                    upstream_subject.get(keys[key]),
                )
        alt_subj_names = [text_(self.request.host)]
        validity_in_days = 365 * 2
        timeout = 10

        # Generate a public key for the common name
        if not os.path.isfile(public_key_path):
            logger.debug('Generating public key %s', public_key_path)
            resp = gen_public_key(
                public_key_path=public_key_path, private_key_path=private_key_path,
                private_key_password=private_key_password, subject=subject, alt_subj_names=alt_subj_names,
                validity_in_days=validity_in_days, timeout=timeout,
                openssl=self.flags.openssl,
            )
            assert(resp is True)

        csr_path = os.path.join(
            self.flags.ca_cert_dir,
            '{0}.{1}'.format(text_(self.request.host), 'csr'),
        )

        # Generate a CSR request for this common name
        if not os.path.isfile(csr_path):
            logger.debug('Generating CSR %s', csr_path)
            resp = gen_csr(
                csr_path=csr_path, key_path=private_key_path, password=private_key_password,
                crt_path=public_key_path, timeout=timeout,
                openssl=self.flags.openssl,
            )
            assert(resp is True)

        ca_key_path = self.flags.ca_key_file
        ca_key_password = ''
        ca_crt_path = self.flags.ca_cert_file
        serial = '%d%d' % (time.time(), os.getpid())

        # Sign generated CSR
        if not os.path.isfile(cert_file_path):
            logger.debug('Signing CSR %s', cert_file_path)
            resp = sign_csr(
                csr_path=csr_path, crt_path=cert_file_path, ca_key_path=ca_key_path,
                ca_key_password=ca_key_password, ca_crt_path=ca_crt_path,
                serial=str(serial), alt_subj_names=alt_subj_names,
                validity_in_days=validity_in_days, timeout=timeout,
                openssl=self.flags.openssl,
            )
            assert(resp is True)

    @staticmethod
    def generated_cert_file_path(ca_cert_dir: str, host: str) -> str:
        return os.path.join(ca_cert_dir, '%s.pem' % host)

    def generate_upstream_certificate(
            self, certificate: Dict[str, Any],
    ) -> str:
        if not (
            self.flags.ca_cert_dir and self.flags.ca_signing_key_file and
            self.flags.ca_cert_file and self.flags.ca_key_file
        ):
            raise HttpProtocolException(
                f'For certificate generation all the following flags are mandatory: '
                f'--ca-cert-file:{ self.flags.ca_cert_file}, '
                f'--ca-key-file:{ self.flags.ca_key_file}, '
                f'--ca-signing-key-file:{ self.flags.ca_signing_key_file}',
            )
        cert_file_path = HttpProxyPlugin.generated_cert_file_path(
            self.flags.ca_cert_dir, text_(self.request.host),
        )
        with self.lock:
            if not os.path.isfile(cert_file_path):
                self.gen_ca_signed_certificate(cert_file_path, certificate)
        return cert_file_path

    def intercept(self) -> Union[socket.socket, bool]:
        """Intercept TLS connection with enhanced error handling."""
        try:
            # Perform SSL/TLS handshake with upstream
            teardown = self.wrap_server()
            if teardown:
                return False
            # Generate certificate and perform handshake with client
            # wrap_client also flushes client data before wrapping
            # sending to client can raise, handle expected exceptions
            teardown = self.wrap_client()
            if teardown:
                return False
            # Update all plugin connection reference
            # TODO(abhinavsingh): Is this required?
            for plugin in self.plugins.values():
                plugin.client._conn = self.client.connection
            return self.client.connection
            
        except Exception as e:
            logger.critical('Unexpected error in intercept: %s', str(e))
            logger.debug('Exception details: %s', traceback.format_exc())
            record_exception('intercept_unknown_error', {
                'client_address': self.client.addr if hasattr(self.client, 'addr') else 'unknown',
                'error': str(e),
                'traceback': traceback.format_exc()
            })
            self._close_and_release()
            return False

    def wrap_server(self) -> bool:
        """Wrap upstream server connection with SSL/TLS with enhanced error handling."""
        try:
            assert self.upstream is not None
            assert isinstance(self.upstream.connection, socket.socket)
            
            # 设置SSL握手超时
            original_timeout = self.upstream.connection.gettimeout()
            self.upstream.connection.settimeout(self.ssl_handshake_timeout)
            
            try:
                # pylint: disable=E1101
                verify_mode = (
                    ssl.VerifyMode.CERT_NONE
                    if self.flags.insecure_tls_interception
                    else ssl.VerifyMode.CERT_REQUIRED
                )
                self.upstream.wrap(
                    text_(self.request.host),
                    self.flags.ca_file,
                    as_non_blocking=True,
                    verify_mode=verify_mode,
                )
                if hasattr(self.upstream, 'ssl_handshake_completed'):
                    self.upstream.ssl_handshake_completed = True
                logger.debug('Server connection wrapped successfully')
                return False
            finally:
                # 恢复原始超时设置
                self.upstream.connection.settimeout(original_timeout)
                
        except ssl.SSLCertVerificationError:    # Server raised certificate verification error
            # When --disable-interception-on-ssl-cert-verification-error flag is on,
            # we will cache such upstream hosts and avoid intercepting them for future
            # requests.
            logger.warning(
                'ssl.SSLCertVerificationError: ' +
                'Server raised cert verification error for upstream: {0}'.format(
                    self.upstream.addr[0],
                ),
            )
            record_exception('server_ssl_cert_verification_error', {
                'host': self.upstream.addr[0] if self.upstream else 'unknown',
                'error': 'Certificate verification failed'
            })
            return True
        except ssl.SSLError as e:
            if e.reason == 'SSLV3_ALERT_HANDSHAKE_FAILURE':
                logger.warning(
                    '{0}: '.format(e.reason) +
                    'Server raised handshake alert failure for upstream: {0}'.format(
                        self.upstream.addr[0],
                    ),
                )
                record_exception('server_ssl_handshake_failure', {
                    'host': self.upstream.addr[0] if self.upstream else 'unknown',
                    'error': e.reason
                })
            else:
                logger.exception(
                    'SSLError when wrapping client for upstream: {0}'.format(
                        self.upstream.addr[0],
                    ), exc_info=e,
                )
                record_exception('server_ssl_general_error', {
                    'host': self.upstream.addr[0] if self.upstream else 'unknown',
                    'error': str(e),
                    'traceback': traceback.format_exc()
                })
            return True
        except Exception as e:
            logger.error('Error wrapping server connection: %s', str(e))
            logger.debug('Exception details: %s', traceback.format_exc())
            record_exception('server_wrap_general_error', {
                'host': self.upstream.addr[0] if self.upstream else 'unknown',
                'error': str(e),
                'traceback': traceback.format_exc()
            })
            return True

    def wrap_client(self) -> bool:
        assert self.upstream is not None and self.flags.ca_signing_key_file is not None
        assert isinstance(self.upstream.connection, ssl.SSLSocket)
        do_close = False
        try:
            # TODO: Perform async certificate generation
            generated_cert = self.generate_upstream_certificate(
                cert_der_to_dict(self.upstream.connection.getpeercert(True)),
            )
            self.client.wrap(self.flags.ca_signing_key_file, generated_cert)
        except subprocess.TimeoutExpired as e:  # Popen communicate timeout
            logger.exception(
                'TimeoutExpired during certificate generation', exc_info=e,
            )
            do_close = True
        except ssl.SSLCertVerificationError:    # Client raised certificate verification error
            # When --disable-interception-on-ssl-cert-verification-error flag is on,
            # we will cache such upstream hosts and avoid intercepting them for future
            # requests.
            logger.warning(
                'ssl.SSLCertVerificationError: ' +
                'Client raised cert verification error for upstream: {0}'.format(
                    self.upstream.addr[0],
                ),
            )
            do_close = True
        except ssl.SSLEOFError as e:
            logger.warning(
                'ssl.SSLEOFError {0} when wrapping client for upstream: {1}'.format(
                    str(e), self.upstream.addr[0],
                ),
            )
            do_close = True
        except ssl.SSLError as e:
            if e.reason in ('TLSV1_ALERT_UNKNOWN_CA', 'UNSUPPORTED_PROTOCOL'):
                logger.warning(
                    '{0}: '.format(e.reason) +
                    'Client raised cert verification error for upstream: {0}'.format(
                        self.upstream.addr[0],
                    ),
                )
            else:
                logger.exception(
                    'OSError when wrapping client for upstream: {0}'.format(
                        self.upstream.addr[0],
                    ), exc_info=e,
                )
            do_close = True
        except BrokenPipeError:
            logger.warning(
                'BrokenPipeError when wrapping client for upstream: {0}'.format(
                    self.upstream.addr[0],
                ),
            )
            do_close = True
        except OSError as e:
            logger.exception(
                'OSError when wrapping client for upstream: {0}'.format(
                    self.upstream.addr[0],
                ), exc_info=e,
            )
            do_close = True
        if not do_close:
            logger.debug('TLS intercepting using %s', generated_cert)
        return do_close

    #
    # Event emitter callbacks
    #

    def emit_request_complete(self) -> None:
        if not self.flags.enable_events:
            return
        assert self.request.port and self.event_queue
        self.event_queue.publish(
            request_id=self.uid,
            event_name=eventNames.REQUEST_COMPLETE,
            event_payload={
                'url': text_(self.request.path)
                if self.request.is_https_tunnel
                else 'http://%s:%d%s' % (text_(self.request.host), self.request.port, text_(self.request.path)),
                'method': text_(self.request.method),
                'headers': {}
                if not self.request.headers else
                {
                    text_(k): text_(v[1])
                    for k, v in self.request.headers.items()
                },
                'body': text_(self.request.body, errors='ignore')
                if self.request.method == httpMethods.POST
                else None,
            },
            publisher_id=self.__class__.__qualname__,
        )

    def emit_response_events(self, chunk_size: int) -> None:
        if not self.flags.enable_events:
            return
        if self.response.is_complete:
            self.emit_response_complete()
        elif self.response.state == httpParserStates.RCVING_BODY:
            self.emit_response_chunk_received(chunk_size)
        elif self.response.state == httpParserStates.HEADERS_COMPLETE:
            self.emit_response_headers_complete()

    def emit_response_headers_complete(self) -> None:
        if not self.flags.enable_events:
            return
        assert self.event_queue
        self.event_queue.publish(
            request_id=self.uid,
            event_name=eventNames.RESPONSE_HEADERS_COMPLETE,
            event_payload={
                'headers': {}
                if not self.response.headers else
                {
                    text_(k): text_(v[1])
                    for k, v in self.response.headers.items()
                },
            },
            publisher_id=self.__class__.__qualname__,
        )

    def emit_response_chunk_received(self, chunk_size: int) -> None:
        if not self.flags.enable_events:
            return
        assert self.event_queue
        self.event_queue.publish(
            request_id=self.uid,
            event_name=eventNames.RESPONSE_CHUNK_RECEIVED,
            event_payload={
                'chunk_size': chunk_size,
                'encoded_chunk_size': chunk_size,
            },
            publisher_id=self.__class__.__qualname__,
        )

    def emit_response_complete(self) -> None:
        if not self.flags.enable_events:
            return
        assert self.event_queue
        self.event_queue.publish(
            request_id=self.uid,
            event_name=eventNames.RESPONSE_COMPLETE,
            event_payload={
                'encoded_response_size': self.response.total_size,
            },
            publisher_id=self.__class__.__qualname__,
        )

    #
    # Internal methods
    #

    def _close_and_release(self) -> bool:
        """Close upstream connection and release any acquired resources with enhanced error handling."""
        try:
            # 输入验证和空指针防护
            if not self.upstream:
                logger.debug('No upstream connection to close')
                return True

            upstream_address = self.upstream.addr if hasattr(self.upstream, 'addr') else 'unknown'
            logger.debug('Closing and releasing resources for upstream: %s', upstream_address)

            if self.flags.enable_conn_pool and self.upstream_conn_pool:
                try:
                    # 检查连接是否仍然有效，如果无效则不归还到池
                    if self._is_connection_valid(self.upstream):
                        with self.lock:
                            self.upstream_conn_pool.release(self.upstream)
                        logger.debug('Connection to %s returned to pool', upstream_address)
                    else:
                        logger.debug('Closing stale connection instead of returning to pool: %s', upstream_address)
                        try:
                            self.upstream.close()
                        except Exception as e:
                            logger.warning('Error closing stale connection %s: %s', upstream_address, str(e))
                            record_exception('stale_connection_close_error', {
                                'upstream_address': upstream_address,
                                'error': str(e)
                            })
                except Exception as e:
                    logger.error('Error managing connection pool for %s: %s', upstream_address, str(e))
                    logger.debug('Exception details: %s', traceback.format_exc())
                    record_exception('connection_pool_error', {
                        'upstream_address': upstream_address,
                        'error': str(e),
                        'traceback': traceback.format_exc()
                    })
                    # 连接池操作失败时，尝试直接关闭连接
                    try:
                        self.upstream.close()
                    except Exception:
                        pass
            else:
                try:
                    self.upstream.close()
                    logger.debug('Directly closed upstream connection: %s', upstream_address)
                except Exception as e:
                    logger.warning('Error closing upstream connection %s: %s', upstream_address, str(e))
                    record_exception('upstream_close_error', {
                        'upstream_address': upstream_address,
                        'error': str(e)
                    })

            # 确保资源被正确清理
            self.upstream = None
            logger.debug('Successfully closed and released resources for upstream: %s', upstream_address)
            return True
            
        except Exception as e:
            logger.error('Error in _close_and_release: %s', str(e))
            logger.debug('Exception details: %s', traceback.format_exc())
            
            # 收集上下文信息
            client_address = self.client.addr if hasattr(self.client, 'addr') else 'unknown'
            upstream_address = self.upstream.addr if (self.upstream and hasattr(self.upstream, 'addr')) else 'unknown'
            
            record_exception('close_and_release_error', {
                'client_address': client_address,
                'upstream_address': upstream_address,
                'error': str(e),
                'traceback': traceback.format_exc()
            })
            
            # 尝试强制关闭客户端连接
            try:
                if self.client and hasattr(self.client, 'close'):
                    self.client.close()
                    logger.debug('Forcefully closed client connection: %s', client_address)
            except Exception as client_close_error:
                logger.warning('Error force-closing client connection %s: %s', client_address, str(client_close_error))
                record_exception('client_force_close_error', {
                    'client_address': client_address,
                    'error': str(client_close_error)
                })
            
            # 确保upstream引用被清除
            try:
                self.upstream = None
            except Exception:
                pass
            
            return True

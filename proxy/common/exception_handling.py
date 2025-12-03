# -*- coding: utf-8 -*-
"""
    proxy.py
    ~~~~~~~~
    ⚡⚡⚡ Fast, Lightweight, Pluggable, TLS interception capable proxy server focused on
    Network monitoring, controls & Application development, testing, debugging.

    :copyright: (c) 2013-present by Abhinav Singh and contributors.
    :license: BSD, see LICENSE for more details.
"""
import logging
import time
import ssl
import socket
import errno
import asyncio
from typing import Any, Dict, List, Optional, Tuple, Type
from dataclasses import dataclass, field
from enum import Enum

from .flag import flags
from .constants import (
    DEFAULT_TIMEOUT, DEFAULT_CONNECT_TIMEOUT, DEFAULT_SSL_HANDSHAKE_TIMEOUT,
    DEFAULT_MAX_RETRIES, DEFAULT_EXCEPTION_ALERT_THRESHOLD, DEFAULT_CONN_CLEANUP_INTERVAL,
    DEFAULT_AUTO_RECOVERY_ENABLED
)

logger = logging.getLogger(__name__)


# 异常统计数据类
@dataclass
class ExceptionStats:
    exception_type: str
    count: int = 0
    last_occurrence: float = 0.0
    occurrences: List[float] = field(default_factory=list)


# 异常处理配置类
@dataclass
class ExceptionHandlingConfig:
    max_retries: int = DEFAULT_MAX_RETRIES
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT
    read_timeout: float = DEFAULT_TIMEOUT
    write_timeout: float = DEFAULT_TIMEOUT
    ssl_handshake_timeout: float = DEFAULT_SSL_HANDSHAKE_TIMEOUT
    idle_timeout: float = DEFAULT_TIMEOUT
    exception_alert_threshold: int = DEFAULT_EXCEPTION_ALERT_THRESHOLD
    conn_cleanup_interval: float = DEFAULT_CONN_CLEANUP_INTERVAL
    auto_recovery_enabled: bool = DEFAULT_AUTO_RECOVERY_ENABLED
    max_restart_attempts: int = 5
    restart_backoff_factor: float = 2.0


# 全局异常统计
class ExceptionStatistics:
    _instance: Optional['ExceptionStatistics'] = None
    _stats: Dict[str, ExceptionStats] = {}
    _lock = asyncio.Lock()

    def __new__(cls) -> 'ExceptionStatistics':
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    @classmethod
    async def record_exception(cls, exception: Exception, context: Optional[Dict[str, Any]] = None) -> None:
        async with cls._lock:
            exc_type = type(exception).__name__
            if exc_type not in cls._stats:
                cls._stats[exc_type] = ExceptionStats(exc_type)
            
            stats = cls._stats[exc_type]
            stats.count += 1
            stats.last_occurrence = time.time()
            stats.occurrences.append(time.time())
            
            # 只保留最近的1000次异常记录
            if len(stats.occurrences) > 1000:
                stats.occurrences.pop(0)
            
            # 检查是否需要触发告警
            config = get_exception_handling_config()
            if stats.count >= config.exception_alert_threshold:
                logger.error(
                    f'EXCEPTION ALERT: {exc_type} has occurred {stats.count} times recently',
                    extra={'context': context, 'exception': exception}
                )

    @classmethod
    async def get_stats(cls) -> Dict[str, ExceptionStats]:
        async with cls._lock:
            return cls._stats.copy()

    @classmethod
    async def reset(cls) -> None:
        async with cls._lock:
            cls._stats.clear()


# 全局配置存储
_exception_handling_config: Optional[ExceptionHandlingConfig] = None


def get_exception_handling_config() -> ExceptionHandlingConfig:
    """获取异常处理配置"""
    global _exception_handling_config
    if _exception_handling_config is None:
        _exception_handling_config = ExceptionHandlingConfig(
            max_retries=flags.max_retries,
            connect_timeout=flags.connect_timeout,
            read_timeout=flags.read_timeout,
            write_timeout=flags.write_timeout,
            ssl_handshake_timeout=flags.ssl_handshake_timeout,
            idle_timeout=flags.idle_timeout,
            exception_alert_threshold=flags.exception_alert_threshold,
            conn_cleanup_interval=flags.conn_cleanup_interval,
            auto_recovery_enabled=flags.auto_recovery_enabled,
            max_restart_attempts=flags.max_restart_attempts,
            restart_backoff_factor=flags.restart_backoff_factor
        )
    return _exception_handling_config


def update_exception_handling_config(config: ExceptionHandlingConfig) -> None:
    """更新异常处理配置"""
    global _exception_handling_config
    _exception_handling_config = config


# 异常处理装饰器
class handle_exceptions:
    """异步函数的异常处理装饰器"""
    
    def __init__(
        self,
        allowed_exceptions: Tuple[Type[Exception], ...] = (Exception,),
        retryable: bool = False,
        max_retries: Optional[int] = None,
        backoff_factor: float = 1.0,
        context: Optional[Dict[str, Any]] = None
    ):
        self.allowed_exceptions = allowed_exceptions
        self.retryable = retryable
        self.max_retries = max_retries or DEFAULT_MAX_RETRIES
        self.backoff_factor = backoff_factor
        self.context = context or {}

    async def __call__(self, func, *args, **kwargs):
        config = get_exception_handling_config()
        max_retries = self.max_retries if self.retryable else 0
        
        for attempt in range(max_retries + 1):
            try:
                return await func(*args, **kwargs)
            except self.allowed_exceptions as e:
                # 记录异常
                await ExceptionStatistics.record_exception(e, self.context)
                
                if attempt == max_retries:
                    logger.error(
                        f'Function {func.__name__} failed after {max_retries + 1} attempts',
                        exc_info=e,
                        extra={'context': self.context}
                    )
                    raise
                
                # 指数退避重试
                backoff_time = self.backoff_factor * (2 ** attempt)
                logger.warning(
                    f'Function {func.__name__} failed (attempt {attempt + 1}/{max_retries + 1}), '
                    f'retrying in {backoff_time:.2f} seconds',
                    exc_info=e,
                    extra={'context': self.context}
                )
                await asyncio.sleep(backoff_time)
        
        return None


# 连接超时上下文管理器
class connection_timeout:
    """连接超时上下文管理器"""
    
    def __init__(self, timeout: float, operation: str = 'connection'):
        self.timeout = timeout
        self.operation = operation
        self._task: Optional[asyncio.Task[Any]] = None
        self._timeout_task: Optional[asyncio.Task[Any]] = None

    async def __aenter__(self):
        loop = asyncio.get_running_loop()
        self._timeout_task = loop.create_task(self._timeout_handler())
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self._timeout_task:
            self._timeout_task.cancel()
            try:
                await self._timeout_task
            except asyncio.CancelledError:
                pass

    async def _timeout_handler(self):
        await asyncio.sleep(self.timeout)
        raise TimeoutError(f'{self.operation} timed out after {self.timeout:.2f} seconds')


# 安全的属性访问函数
def safe_getattr(obj: Any, attr: str, default: Any = None) -> Any:
    """安全地获取对象属性"""
    try:
        return getattr(obj, attr, default)
    except Exception as e:
        logger.warning(f'Safe getattr failed for {attr}: {e}')
        return default


# 网络异常检查函数
def is_network_exception(e: Exception) -> bool:
    """检查是否为网络异常"""
    network_errors = (
        socket.timeout,
        ssl.SSLWantReadError,
        ssl.SSLWantWriteError,
        ssl.SSLError,
        BrokenPipeError,
        ConnectionResetError,
        ConnectionRefusedError,
        OSError,
    )
    
    return isinstance(e, network_errors) or (
        isinstance(e, OSError) and e.errno in [
            errno.ETIMEDOUT,
            errno.EHOSTUNREACH,
            errno.ECONNRESET,
            errno.ECONNREFUSED,
            errno.EPIPE,
            errno.ENETUNREACH,
        ]
    )


# 初始化配置
def initialize_exception_handling() -> None:
    """初始化异常处理系统"""
    # 添加配置项到flags
    flags.add_argument(
        '--max-retries',
        type=int,
        default=DEFAULT_MAX_RETRIES,
        help=f'Default: {DEFAULT_MAX_RETRIES}. Maximum number of retries for failed operations.'
    )
    
    flags.add_argument(
        '--connect-timeout',
        type=float,
        default=DEFAULT_CONNECT_TIMEOUT,
        help=f'Default: {DEFAULT_CONNECT_TIMEOUT}s. Connection timeout for network operations.'
    )
    
    flags.add_argument(
        '--read-timeout',
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f'Default: {DEFAULT_TIMEOUT}s. Read timeout for network operations.'
    )
    
    flags.add_argument(
        '--write-timeout',
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f'Default: {DEFAULT_TIMEOUT}s. Write timeout for network operations.'
    )
    
    flags.add_argument(
        '--ssl-handshake-timeout',
        type=float,
        default=DEFAULT_SSL_HANDSHAKE_TIMEOUT,
        help=f'Default: {DEFAULT_SSL_HANDSHAKE_TIMEOUT}s. SSL handshake timeout.'
    )
    
    flags.add_argument(
        '--idle-timeout',
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f'Default: {DEFAULT_TIMEOUT}s. Idle connection timeout.'
    )
    
    flags.add_argument(
        '--exception-alert-threshold',
        type=int,
        default=DEFAULT_EXCEPTION_ALERT_THRESHOLD,
        help=f'Default: {DEFAULT_EXCEPTION_ALERT_THRESHOLD}. Threshold for exception alerts.'
    )
    
    flags.add_argument(
        '--conn-cleanup-interval',
        type=float,
        default=DEFAULT_CONN_CLEANUP_INTERVAL,
        help=f'Default: {DEFAULT_CONN_CLEANUP_INTERVAL}s. Connection cleanup interval.'
    )
    
    flags.add_argument(
        '--auto-recovery-enabled',
        action='store_true',
        default=DEFAULT_AUTO_RECOVERY_ENABLED,
        help=f'Default: {DEFAULT_AUTO_RECOVERY_ENABLED}. Enable auto-recovery mechanism.'
    )
    
    flags.add_argument(
        '--max-restart-attempts',
        type=int,
        default=5,
        help='Default: 5. Maximum number of restart attempts for failed components.'
    )
    
    flags.add_argument(
        '--restart-backoff-factor',
        type=float,
        default=2.0,
        help='Default: 2.0. Backoff factor for component restarts.'
    )
    
    logger.info('Exception handling system initialized')
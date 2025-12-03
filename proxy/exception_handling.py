import time
import threading
import traceback
from typing import Dict, List, Optional, Type, Any
from dataclasses import dataclass, field
from datetime import datetime, timedelta

# Logger
import logging
logger = logging.getLogger(__name__)

@dataclass
class ExceptionHandlingConfig:
    """Configuration for exception handling and auto recovery mechanisms."""
    # Retry configuration
    max_retries: int = 3
    exponential_backoff_base: float = 2.0
    exponential_backoff_max: float = 30.0
    
    # Alert configuration
    exception_alert_threshold: int = 10
    
    # Connection cleanup configuration
    connection_cleanup_interval: float = 60.0
    connection_establishment_timeout: float = 10.0
    data_read_timeout: float = 30.0
    data_write_timeout: float = 30.0
    ssl_handshake_timeout: float = 10.0
    connection_idle_timeout: float = 300.0
    
    # Auto recovery configuration
    enable_auto_recovery: bool = True
    enable_health_check: bool = True
    health_check_interval: float = 30.0
    health_check_timeout: float = 5.0
    max_restart_attempts: int = 5
    
    # Certificate configuration
    certificate_retry_delay: float = 5.0
    max_certificate_retries: int = 3
    enable_backup_certificate: bool = True
    
    # Connection pool configuration
    connection_pool_cleanup_interval: float = 300.0
    connection_pool_max_idle_time: float = 600.0
    
    # Logging configuration
    log_exception_stacktrace: bool = True
    log_exception_context: bool = True
    
    # Feature flags
    enable_connection_timeouts: bool = True
    enable_ssl_handshake_timeout: bool = True
    enable_idle_connection_cleanup: bool = True
    enable_connection_pool_cleanup: bool = True
    
    # Statistics configuration
    exception_statistics_interval: float = 60.0
    exception_statistics_retention: float = 3600.0

@dataclass
class ExceptionStatistics:
    """Statistics for tracking exceptions."""
    exceptions: List[Dict[str, Any]] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)
    
    def record_exception(self, exception_type: str, context: Optional[Dict[str, Any]] = None) -> None:
        """Record an exception."""
        with self.lock:
            self.exceptions.append({
                'type': exception_type,
                'timestamp': datetime.now(),
                'context': context or {}
            })
    
    def get_statistics(self) -> Dict[str, int]:
        """Get exception statistics."""
        with self.lock:
            stats: Dict[str, int] = {}
            for exception in self.exceptions:
                exception_type = exception['type']
                if exception_type in stats:
                    stats[exception_type] += 1
                else:
                    stats[exception_type] = 1
            return stats
    
    def cleanup_old_statistics(self, retention_time: float) -> None:
        """Clean up old statistics."""
        with self.lock:
            cutoff_time = datetime.now() - timedelta(seconds=retention_time)
            self.exceptions = [
                exception for exception in self.exceptions
                if exception['timestamp'] > cutoff_time
            ]
    
    def get_exception_count(self, exception_type: Optional[str] = None) -> int:
        """Get the count of exceptions."""
        with self.lock:
            if exception_type:
                return sum(1 for exception in self.exceptions if exception['type'] == exception_type)
            return len(self.exceptions)

def handle_exceptions(config: ExceptionHandlingConfig, statistics: ExceptionStatistics, context: Optional[Dict[str, Any]] = None):
    """Decorator to handle exceptions."""
    def decorator(func):
        def wrapper(*args, **kwargs):
            for attempt in range(config.max_retries + 1):
                try:
                    return func(*args, **kwargs)
                except Exception as e:
                    exception_type = type(e).__name__
                    statistics.record_exception(exception_type, context)
                    
                    # Log the exception
                    logger.error(f'Exception in {func.__name__}: {e}', exc_info=config.log_exception_stacktrace)
                    if config.log_exception_context and context:
                        logger.error(f'Exception context: {context}')
                    
                    # Check if we should retry
                    if attempt < config.max_retries:
                        backoff_time = min(
                            config.exponential_backoff_base ** attempt,
                            config.exponential_backoff_max
                        )
                        logger.info(f'Retrying {func.__name__} in {backoff_time} seconds (attempt {attempt + 1}/{config.max_retries})')
                        time.sleep(backoff_time)
                    else:
                        logger.error(f'Max retries exceeded for {func.__name__}')
                        raise
        return wrapper
    return decorator

def health_check(component: Any, timeout: float, statistics: ExceptionStatistics, config: ExceptionHandlingConfig) -> bool:
    """Perform a health check on a component."""
    try:
        # Check if the component has a health_check method
        if hasattr(component, 'health_check'):
            return component.health_check(timeout)
        
        # Check if the component is running
        if hasattr(component, 'is_running'):
            return component.is_running()
        
        # Check if the component has a setup method (indicates it can be restarted)
        if hasattr(component, 'setup'):
            return True
        
        # Default to healthy if we can't determine the status
        return True
        
    except Exception as e:
        exception_type = type(e).__name__
        statistics.record_exception(exception_type, {'component': component.__class__.__name__})
        logger.error(f'Health check failed for {component.__class__.__name__}: {e}', exc_info=config.log_exception_stacktrace)
        return False

def restart_component(component: Any, statistics: ExceptionStatistics, config: ExceptionHandlingConfig) -> bool:
    """Restart a component."""
    try:
        logger.info(f'Restarting component: {component.__class__.__name__}')
        
        # Shutdown the component if it has a shutdown method
        if hasattr(component, 'shutdown'):
            component.shutdown()
        
        # Setup the component if it has a setup method
        if hasattr(component, 'setup'):
            component.setup()
        
        logger.info(f'Successfully restarted component: {component.__class__.__name__}')
        return True
        
    except Exception as e:
        exception_type = type(e).__name__
        statistics.record_exception(exception_type, {'component': component.__class__.__name__})
        logger.error(f'Failed to restart component {component.__class__.__name__}: {e}', exc_info=config.log_exception_stacktrace)
        return False

def auto_recover(component: Any, statistics: ExceptionStatistics, config: ExceptionHandlingConfig) -> bool:
    """Automatically recover a failed component."""
    if not config.enable_auto_recovery:
        logger.info('Auto recovery is disabled')
        return False
    
    # Check if the component is healthy
    if health_check(component, config.health_check_timeout, statistics, config):
        return True
    
    # Attempt to restart the component
    for attempt in range(config.max_restart_attempts):
        if restart_component(component, statistics, config):
            # Verify the component is now healthy
            if health_check(component, config.health_check_timeout, statistics, config):
                return True
        
        # Backoff before next attempt
        backoff_time = min(
            config.exponential_backoff_base ** attempt,
            config.exponential_backoff_max
        )
        logger.info(f'Waiting {backoff_time} seconds before next restart attempt')
        time.sleep(backoff_time)
    
    logger.error(f'Max restart attempts exceeded for {component.__class__.__name__}')
    return False

def cleanup_connections(executors: Any, idle_timeout: float, statistics: ExceptionStatistics, config: ExceptionHandlingConfig) -> None:
    """Clean up idle connections."""
    try:
        if not executors:
            return
        
        logger.info('Cleaning up idle connections')
        cleaned_count = executors.cleanup_idle_connections(idle_timeout)
        logger.info(f'Cleaned up {cleaned_count} idle connections')
        
    except Exception as e:
        exception_type = type(e).__name__
        statistics.record_exception(exception_type, {'action': 'connection_cleanup'})
        logger.error(f'Connection cleanup failed: {e}', exc_info=config.log_exception_stacktrace)

def cleanup_connection_pool(acceptors: Any, max_idle_time: float, statistics: ExceptionStatistics, config: ExceptionHandlingConfig) -> None:
    """Clean up connection pool."""
    try:
        if not acceptors:
            return
        
        logger.info('Cleaning up connection pool')
        cleaned_count = acceptors.cleanup_connection_pool(max_idle_time)
        logger.info(f'Cleaned up {cleaned_count} connection pool entries')
        
    except Exception as e:
        exception_type = type(e).__name__
        statistics.record_exception(exception_type, {'action': 'connection_pool_cleanup'})
        logger.error(f'Connection pool cleanup failed: {e}', exc_info=config.log_exception_stacktrace)

def check_exception_threshold(statistics: ExceptionStatistics, config: ExceptionHandlingConfig) -> bool:
    """Check if exception count exceeds threshold."""
    try:
        total_exceptions = statistics.get_exception_count()
        if total_exceptions > config.exception_alert_threshold:
            logger.warning(f'Exception count exceeds threshold: {total_exceptions}/{config.exception_alert_threshold}')
            return True
        return False
        
    except Exception as e:
        logger.error(f'Exception threshold check failed: {e}', exc_info=True)
        return False

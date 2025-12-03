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
import argparse
import multiprocessing
from typing import TYPE_CHECKING, Any, List, Type, TypeVar, Optional
from multiprocessing import connection

from ...common.flag import flags
from ...common.constants import DEFAULT_THREADLESS, DEFAULT_NUM_WORKERS


if TYPE_CHECKING:   # pragma: no cover
    from ..event import EventQueue
    from .threadless import Threadless

T = TypeVar('T', bound='Threadless[Any]')

logger = logging.getLogger(__name__)


flags.add_argument(
    '--threadless',
    action='store_true',
    default=DEFAULT_THREADLESS,
    help='Default: ' + ('True' if DEFAULT_THREADLESS else 'False') + '.  ' +
    'Enabled by default on Python 3.8+ (mac, linux).  ' +
    'When disabled a new thread is spawned '
    'to handle each client connection.',
)

flags.add_argument(
    '--threaded',
    action='store_true',
    default=not DEFAULT_THREADLESS,
    help='Default: ' + ('True' if not DEFAULT_THREADLESS else 'False') + '.  ' +
    'Disabled by default on Python < 3.8 and windows.  ' +
    'When enabled a new thread is spawned '
    'to handle each client connection.',
)

flags.add_argument(
    '--num-workers',
    type=int,
    default=DEFAULT_NUM_WORKERS,
    help='Defaults to number of CPU cores.',
)


class ThreadlessPool:
    """Manages lifecycle of threadless pool and delegates work to them
    using a round-robin strategy.

    Example usage::

        with ThreadlessPool(flags=...) as pool:
            while True:
                time.sleep(1)

    If necessary, start multiple threadless pool with different
    work classes.
    """

    def __init__(
        self,
        flags: argparse.Namespace,
        executor_klass: Type['T'],
        event_queue: Optional['EventQueue'] = None,
    ) -> None:
        self.flags = flags
        self.event_queue = event_queue
        # Threadless worker communication states
        self.work_queues: List[connection.Connection] = []
        self.work_pids: List[int] = []
        self.work_locks: List['multiprocessing.synchronize.Lock'] = []
        # List of threadless workers
        self._executor_klass = executor_klass
        # FIXME: Instead of Any type must be the executor klass
        self._workers: List[Any] = []
        self._processes: List[multiprocessing.Process] = []
        # Health check and auto-restart
        self.health_check_interval = getattr(flags, 'health_check_interval', 10)
        self.max_restart_attempts = getattr(flags, 'max_restart_attempts', 3)
        self.restart_attempts: List[int] = [0] * flags.num_workers

    def __enter__(self) -> 'ThreadlessPool':
        self.setup()
        return self

    def __exit__(self, *args: Any) -> None:
        self.shutdown()

    def health_check(self) -> None:
        """Perform health check on all threadless worker processes and restart any that have crashed."""
        for i in range(len(self._processes)):
            if not self._processes[i].is_alive():
                logger.error('Threadless worker#%d has crashed. Restarting...' % i)
                if self.restart_attempts[i] < self.max_restart_attempts:
                    self.restart_attempts[i] += 1
                    try:
                        # Clean up old process and resources
                        self._processes[i].join(timeout=1)
                        if self._processes[i].is_alive():
                            self._processes[i].terminate()
                            self._processes[i].join(timeout=1)
                        self.work_queues[i].close()
                        
                        # Start new threadless worker
                        self.work_locks.append(multiprocessing.Lock())
                        pipe = multiprocessing.Pipe()
                        self.work_queues.append(pipe[0])
                        w = self._executor_klass(
                            iid=str(i),
                            work_queue=pipe[1],
                            flags=self.flags,
                            event_queue=self.event_queue,
                        )
                        self._workers.append(w)
                        p = multiprocessing.Process(target=w.run)
                        self._processes.append(p)
                        p.start()
                        assert p.pid
                        self.work_pids.append(p.pid)
                        logger.debug('Restarted threadless#%d process#%d', i, p.pid)
                        
                        # Remove old worker and process from lists
                        self._workers.pop(i)
                        self._processes.pop(i)
                        self.work_pids.pop(i)
                        self.work_queues.pop(i)
                        self.work_locks.pop(i)
                        
                        logger.info('Threadless worker#%d has been successfully restarted' % i)
                    except Exception as e:
                        logger.error('Failed to restart threadless worker#%d: %s' % (i, str(e)))
                else:
                    logger.error('Max restart attempts exceeded for threadless worker#%d. Giving up.' % i)

    def setup(self) -> None:
        """Setup threadless processes."""
        if self.flags.threadless:
            for index in range(self.flags.num_workers):
                self._start_worker(index)
            logger.info(
                'Started {0} threadless workers'.format(
                    self.flags.num_workers,
                ),
            )

    def shutdown(self) -> None:
        """Shutdown threadless processes."""
        if self.flags.threadless:
            self._shutdown_workers()
            logger.info(
                'Stopped {0} threadless workers'.format(
                    self.flags.num_workers,
                ),
            )

    def _start_worker(self, index: int) -> None:
        """Starts a threadless worker."""
        self.work_locks.append(multiprocessing.Lock())
        pipe = multiprocessing.Pipe()
        self.work_queues.append(pipe[0])
        w = self._executor_klass(
            iid=str(index),
            work_queue=pipe[1],
            flags=self.flags,
            event_queue=self.event_queue,
        )
        self._workers.append(w)
        p = multiprocessing.Process(target=w.run)
        # p.daemon = True
        self._processes.append(p)
        p.start()
        assert p.pid
        self.work_pids.append(p.pid)
        logger.debug('Started threadless#%d process#%d', index, p.pid)

    def _shutdown_workers(self) -> None:
        """Pop a running threadless worker and clean it up."""
        for index in range(self.flags.num_workers):
            self._workers[index].running.set()
        for _ in range(self.flags.num_workers):
            pid = self.work_pids[-1]
            self._processes.pop().join()
            self._workers.pop()
            self.work_pids.pop()
            self.work_queues.pop().close()
            logger.debug('Stopped threadless process#%d', pid)
        self.work_locks = []

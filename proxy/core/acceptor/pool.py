# -*- coding: utf-8 -*-
"""
    proxy.py
    ~~~~~~~~
    ⚡⚡⚡ Fast, Lightweight, Pluggable, TLS interception capable proxy server focused on
    Network monitoring, controls & Application development, testing, debugging.

    :copyright: (c) 2013-present by Abhinav Singh and contributors.
    :license: BSD, see LICENSE for more details.

    .. spelling::

       acceptor
       acceptors
       pre
"""
import logging
import argparse
import multiprocessing
import time
import uuid
from typing import TYPE_CHECKING, Any, List, Optional
from multiprocessing import connection
from multiprocessing.reduction import send_handle

from ...core.event import eventNames

from .acceptor import Acceptor
from ..listener import ListenerPool
from ...common.flag import flags
from ...common.constants import DEFAULT_NUM_ACCEPTORS


if TYPE_CHECKING:   # pragma: no cover
    from ..event import EventQueue

logger = logging.getLogger(__name__)


flags.add_argument(
    '--num-acceptors',
    type=int,
    default=DEFAULT_NUM_ACCEPTORS,
    help='Defaults to number of CPU cores.',
)


class AcceptorPool:
    """AcceptorPool is a helper class which pre-spawns
    :py:class:`~proxy.core.acceptor.acceptor.Acceptor` processes to
    utilize all available CPU cores for accepting new work.

    A file descriptor to consume work from is shared with
    :py:class:`~proxy.core.acceptor.acceptor.Acceptor` processes over a
    pipe.  Each :py:class:`~proxy.core.acceptor.acceptor.Acceptor`
    process then concurrently accepts new work over the shared file
    descriptor.

    Example usage:

        with AcceptorPool(flags=...) as pool:
            while True:
                time.sleep(1)

    `flags.work_klass` must implement :py:class:`~proxy.core.work.Work` class.
    """

    def __init__(
            self,
            flags: argparse.Namespace,
            listeners: ListenerPool,
            executor_queues: List[connection.Connection],
            executor_pids: List[int],
            executor_locks: List['multiprocessing.synchronize.Lock'],
            event_queue: Optional['EventQueue'] = None,
    ) -> None:
        self.flags = flags
        # File descriptor to use for accepting new work
        self.listeners: ListenerPool = listeners
        # Available executors
        self.executor_queues: List[connection.Connection] = executor_queues
        self.executor_pids: List[int] = executor_pids
        self.executor_locks: List['multiprocessing.synchronize.Lock'] = executor_locks
        # Eventing core queue
        self.event_queue: Optional['EventQueue'] = event_queue
        # Acceptor process instances
        self.acceptors: List[Acceptor] = []
        # Fd queues used to share file descriptor with acceptor processes
        self.fd_queues: List[connection.Connection] = []
        # Internals
        self.lock = multiprocessing.Lock()
        # self.semaphore = multiprocessing.Semaphore(0)
        # Acceptor monitoring
        self.monitor_thread: Optional[threading.Thread] = None
        self.monitor_shutdown: Optional[threading.Event] = None
        self.monitoring_enabled: bool = True

    def __enter__(self) -> 'AcceptorPool':
        self.setup()
        return self

    def __exit__(self, *args: Any) -> None:
        self.shutdown()

    def setup(self) -> None:
        """Setup acceptors."""
        self._start()
        # Start acceptor monitoring thread
        self.monitor_shutdown = threading.Event()
        self.monitor_thread = threading.Thread(
            target=self._monitor_acceptors,
            daemon=True
        )
        self.monitor_thread.start()
        logger.debug('Acceptor monitoring thread started')
        execution_mode = (
            (
                'threadless (local)'
                if self.flags.local_executor
                else 'threadless (remote)'
            )
            if self.flags.threadless
            else 'threaded'
        )
        logger.debug(
            'Started %d acceptors in %s mode'
            % (
                self.flags.num_acceptors,
                execution_mode,
            ),
        )
        # Send file descriptor to all acceptor processes.
        for index in range(self.flags.num_acceptors):
            self.fd_queues[index].send(len(self.listeners.pool))
            for listener in self.listeners.pool:
                fd = listener.fileno()
                assert fd is not None
                send_handle(
                    self.fd_queues[index],
                    fd,
                    self.acceptors[index].pid,
                )
            self.fd_queues[index].close()

    def shutdown(self) -> None:
        # Stop monitoring thread first
        if self.monitor_shutdown:
            self.monitor_shutdown.set()
        if self.monitor_thread:
            self.monitor_thread.join()
        logger.debug('Acceptor monitoring thread shutdown')
        
        logger.debug('Shutting down %d acceptors' % self.flags.num_acceptors)
        for acceptor in self.acceptors:
            acceptor.running.set()
        for acceptor in self.acceptors:
            acceptor.join()
        logger.debug('Acceptors shutdown')

    def _start(self) -> None:
        """Start acceptor processes."""
        for acceptor_id in range(self.flags.num_acceptors):
            work_queue = multiprocessing.Pipe()
            acceptor = Acceptor(
                idd=acceptor_id,
                fd_queue=work_queue[1],
                flags=self.flags,
                lock=self.lock,
                # semaphore=self.semaphore,
                event_queue=self.event_queue,
                executor_queues=self.executor_queues,
                executor_pids=self.executor_pids,
                executor_locks=self.executor_locks,
            )
            acceptor.start()
            logger.debug(
                'Started acceptor#%d process %d',
                acceptor_id,
                acceptor.pid,
            )
            self.acceptors.append(acceptor)
            self.fd_queues.append(work_queue[0])

    def _monitor_acceptors(self) -> None:
        """Monitor acceptor processes and restart if any crash."""
        while not self.monitor_shutdown.is_set():
            try:
                time.sleep(1)  # Check every second
                for index, acceptor in enumerate(self.acceptors):
                    if not acceptor.is_alive():
                        logger.error('Acceptor#%d (pid %d) has crashed, restarting...', 
                                   index, acceptor.pid if hasattr(acceptor, 'pid') else 'N/A')
                        
                        # Remove the crashed acceptor
                        self.acceptors.pop(index)
                        if index < len(self.fd_queues):
                            self.fd_queues.pop(index)
                        
                        # Restart a new acceptor
                        work_queue = multiprocessing.Pipe()
                        new_acceptor = Acceptor(
                            idd=index,  # Reuse the same ID
                            fd_queue=work_queue[1],
                            flags=self.flags,
                            lock=self.lock,
                            event_queue=self.event_queue,
                            executor_queues=self.executor_queues,
                            executor_pids=self.executor_pids,
                            executor_locks=self.executor_locks,
                        )
                        new_acceptor.start()
                        
                        # Send file descriptors to the new acceptor
                        work_queue[0].send(len(self.listeners.pool))
                        for listener in self.listeners.pool:
                            fd = listener.fileno()
                            assert fd is not None
                            send_handle(
                                work_queue[0],
                                fd,
                                new_acceptor.pid,
                            )
                        work_queue[0].close()
                        
                        # Add back to the list
                        self.acceptors.insert(index, new_acceptor)
                        
                        logger.info('Restarted acceptor#%d with pid %d', index, new_acceptor.pid)
                        
                        # Publish acceptor crash and restart event
                        if self.event_queue:
                            self.event_queue.publish(
                                request_id=str(uuid.uuid4()),  # Generate a unique request ID
                                event_name=eventNames.ACCEPTOR_CRASHED,
                                event_payload={
                                    'acceptor_id': index,
                                    'old_pid': acceptor.pid if hasattr(acceptor, 'pid') else None,
                                    'new_pid': new_acceptor.pid,
                                    'timestamp': time.time()
                                },
                                publisher_id=self.__class__.__qualname__
                            )
            except Exception as e:
                logger.error('Error in acceptor monitoring thread: {0}'.format(e), exc_info=True)
                time.sleep(5)  # Wait longer before next check if there's an error

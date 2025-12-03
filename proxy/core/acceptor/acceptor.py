# -*- coding: utf-8 -*-
"""
    proxy.py
    ~~~~~~~~
    ⚡⚡⚡ Fast, Lightweight, Pluggable, TLS interception capable proxy server focused on
    Network monitoring, controls & Application development, testing, debugging.

    :copyright: (c) 2013-present by Abhinav Singh and contributors.
    :license: BSD, see LICENSE for more details.

    .. spelling::

       pre
"""
import socket
import logging
import argparse
import selectors
import threading
import multiprocessing
import multiprocessing.synchronize
import traceback
from typing import Dict, List, Tuple, Optional
from multiprocessing import connection
from multiprocessing.reduction import recv_handle

from ..work import start_threaded_work, delegate_work_to_pool
from ..event import EventQueue
from ..work.fd import LocalFdExecutor
from ...common.flag import flags
from ...common.types import HostPort
from ...common.logger import Logger
from ...common.backports import NonBlockingQueue
from ...common.constants import DEFAULT_LOCAL_EXECUTOR
from ...common.exception_monitor import record_exception


logger = logging.getLogger(__name__)


flags.add_argument(
    '--local-executor',
    type=int,
    default=int(DEFAULT_LOCAL_EXECUTOR),
    help='Default: ' + ('1' if DEFAULT_LOCAL_EXECUTOR else '0') + '.  ' +
    'Enabled by default.  Use 0 to disable.  When enabled acceptors ' +
    'will make use of local (same process) executor instead of distributing load across ' +
    'remote (other process) executors.  Enable this option to achieve CPU affinity between ' +
    'acceptors and executors, instead of using underlying OS kernel scheduling algorithm.',
)


class Acceptor(multiprocessing.Process):
    """Work acceptor process.

    On start-up, `Acceptor` accepts a file descriptor which will be used to
    accept new work.  File descriptor is accepted over a `fd_queue`.

    `Acceptor` goes on to listen for new work over the received server socket.
    By default, `Acceptor` will spawn a new thread to handle each work.

    However, when ``--threadless`` option is enabled without ``--local-executor``,
    `Acceptor` process will also pre-spawns a
    :class:`~proxy.core.acceptor.threadless.Threadless` process during start-up.
    Accepted work is delegated to these :class:`~proxy.core.acceptor.threadless.Threadless`
    processes. `Acceptor` process shares accepted work with a
    :class:`~proxy.core.acceptor.threadless.Threadless` process over it's dedicated pipe.
    """

    def __init__(
            self,
            idd: int,
            fd_queue: connection.Connection,
            flags: argparse.Namespace,
            lock: 'multiprocessing.synchronize.Lock',
            # semaphore: multiprocessing.synchronize.Semaphore,
            executor_queues: List[connection.Connection],
            executor_pids: List[int],
            executor_locks: List['multiprocessing.synchronize.Lock'],
            event_queue: Optional[EventQueue] = None,
    ) -> None:
        super().__init__()
        self.flags = flags
        # Eventing core queue
        self.event_queue = event_queue
        # Index assigned by `AcceptorPool`
        self.idd = idd
        # Mutex used for synchronization with acceptors
        self.lock = lock
        # self.semaphore = semaphore
        # Queue over which server socket fd is received on start-up
        self.fd_queue: connection.Connection = fd_queue
        # Available executors
        self.executor_queues = executor_queues
        self.executor_pids = executor_pids
        self.executor_locks = executor_locks
        # Selector
        self.running = multiprocessing.Event()
        self.selector: Optional[selectors.DefaultSelector] = None
        # File descriptors used to accept new work
        self.socks: Dict[int, socket.socket] = {}
        # Internals
        self._total: Optional[int] = None
        self._local_work_queue: Optional['NonBlockingQueue'] = None
        self._local: Optional[LocalFdExecutor] = None
        self._lthread: Optional[threading.Thread] = None

    def accept(
            self,
            events: List[Tuple[selectors.SelectorKey, int]],
    ) -> List[Tuple[socket.socket, Optional[HostPort]]]:
        works = []
        for key, mask in events:
            if mask & selectors.EVENT_READ:
                try:
                    conn, addr = self.socks[key.data].accept()
                    logging.debug(
                        'Accepting new work#{0}'.format(conn.fileno()),
                    )
                    works.append((conn, addr or None))
                except BlockingIOError:
                    # logger.info('blocking io error')
                    pass
                except Exception as e:
                    logger.error('Error accepting connection: %s', str(e))
                    logger.debug('Exception details: %s', traceback.format_exc())
                    record_exception('acceptor_accept_error', {
                        'error': str(e),
                        'traceback': traceback.format_exc()
                    })
        return works

    def run_once(self) -> None:
        if self.selector is not None:
            try:
                events = self.selector.select(timeout=1)
                if len(events) == 0:
                    return
                
                locked, works = False, []
                try:
                    if self.lock.acquire(block=False):
                        locked = True
                        works = self.accept(events)
                finally:
                    if locked:
                        self.lock.release()
                
                for work in works:
                    if self.flags.threadless and \
                            self.flags.local_executor:
                        assert self._local_work_queue
                        self._local_work_queue.put(work)
                    else:
                        self._work(*work)
            except Exception as e:
                logger.error('Error in Acceptor run_once: %s', str(e))
                logger.debug('Exception details: %s', traceback.format_exc())
                record_exception('acceptor_run_once_error', {
                    'error': str(e),
                    'traceback': traceback.format_exc()
                })

    def run(self) -> None:
        Logger.setup(
            self.flags.log_file, self.flags.log_level,
            self.flags.log_format,
        )
        self.selector = selectors.DefaultSelector()
        try:
            self._recv_and_setup_socks()
            if self.flags.threadless and self.flags.local_executor:
                self._start_local()
            for fileno in self.socks:
                self.selector.register(
                    fileno, selectors.EVENT_READ, fileno,
                )
            while not self.running.is_set():
                try:
                    self.run_once()
                except Exception as e:
                    logger.error('Unhandled exception in Acceptor run loop: %s', str(e))
                    logger.debug('Exception details: %s', traceback.format_exc())
                    record_exception('acceptor_run_loop_error', {
                        'error': str(e),
                        'traceback': traceback.format_exc()
                    })
                    # 短暂睡眠以防止异常风暴
                    import time
                    time.sleep(0.1)
        except KeyboardInterrupt:
            pass
        except Exception as e:
            logger.critical('Critical error in Acceptor run: %s', str(e))
            logger.debug('Exception details: %s', traceback.format_exc())
            record_exception('acceptor_critical_error', {
                'error': str(e),
                'traceback': traceback.format_exc()
            })
        finally:
            try:
                if self.selector:
                    for fileno in self.socks:
                        try:
                            self.selector.unregister(fileno)
                        except Exception as e:
                            logger.warning('Error unregistering selector for fileno %d: %s', fileno, str(e))
            except Exception as e:
                logger.warning('Error in selector cleanup: %s', str(e))
                
            try:
                if self.flags.threadless and self.flags.local_executor:
                    self._stop_local()
            except Exception as e:
                logger.warning('Error stopping local executor: %s', str(e))
                
            try:
                for fileno in self.socks:
                    try:
                        self.socks[fileno].close()
                    except Exception as e:
                        logger.warning('Error closing socket %d: %s', fileno, str(e))
                self.socks.clear()
            except Exception as e:
                logger.warning('Error in socket cleanup: %s', str(e))
                
            try:
                if self.selector:
                    self.selector.close()
            except Exception as e:
                logger.warning('Error closing selector: %s', str(e))
                
            logger.debug('Acceptor#%d shutdown', self.idd)

    def _recv_and_setup_socks(self) -> None:
        # TODO: Use selector on fd_queue so that we can
        # dynamically accept from new fds.
        try:
            for _ in range(self.fd_queue.recv()):
                fileno = recv_handle(self.fd_queue)
                sock = socket.socket(fileno=socket.dup(fileno))  # type: ignore[attr-defined]
                self.socks[fileno] = sock
            self.fd_queue.close()
        except Exception as e:
            logger.error('Error receiving and setting up sockets: %s', str(e))
            logger.debug('Exception details: %s', traceback.format_exc())
            record_exception('acceptor_setup_socks_error', {
                'error': str(e),
                'traceback': traceback.format_exc()
            })
            raise

    def _start_local(self) -> None:
        try:
            assert self.socks
            self._local_work_queue = NonBlockingQueue()
            self._local = LocalFdExecutor(
                iid=self.idd,
                work_queue=self._local_work_queue,
                flags=self.flags,
                event_queue=self.event_queue,
            )
            self._lthread = threading.Thread(target=self._local.run)
            self._lthread.daemon = True
            self._lthread.start()
        except Exception as e:
            logger.error('Error starting local executor: %s', str(e))
            logger.debug('Exception details: %s', traceback.format_exc())
            record_exception('acceptor_start_local_error', {
                'error': str(e),
                'traceback': traceback.format_exc()
            })
            raise

    def _stop_local(self) -> None:
        try:
            if self._lthread is not None and \
                    self._local_work_queue is not None:
                self._local_work_queue.put(False)
                self._lthread.join(timeout=5.0)  # 添加超时防止无限等待
                if self._lthread.is_alive():
                    logger.warning('Local executor thread did not join within timeout')
        except Exception as e:
            logger.error('Error stopping local executor: %s', str(e))
            logger.debug('Exception details: %s', traceback.format_exc())
            record_exception('acceptor_stop_local_error', {
                'error': str(e),
                'traceback': traceback.format_exc()
            })

    def _work(self, conn: socket.socket, addr: Optional[HostPort]) -> None:
        try:
            self._total = self._total or 0
            if self.flags.threadless:
                # Index of worker to which this work should be dispatched
                # Use round-robin strategy by default.
                #
                # By default all acceptors will start sending work to
                # 1st workers.  To randomize, we offset index by idd.
                index = (self._total + self.idd) % self.flags.num_workers
                thread = threading.Thread(
                    target=self._safe_delegate_work,
                    args=(
                        self.executor_pids[index],
                        self.executor_queues[index],
                        self.executor_locks[index],
                        conn,
                        addr,
                        self.flags.unix_socket_path,
                        index,
                    ),
                )
                thread.start()
            else:
                thread = threading.Thread(
                    target=self._safe_start_threaded_work,
                    args=(
                        self.flags,
                        conn,
                        addr,
                        self.event_queue,
                        self.__class__.__qualname__,
                    ),
                )
                thread.start()
            self._total += 1
        except Exception as e:
            logger.error('Error starting work: %s', str(e))
            logger.debug('Exception details: %s', traceback.format_exc())
            record_exception('acceptor_start_work_error', {
                'error': str(e),
                'traceback': traceback.format_exc(),
                'client_addr': str(addr)
            })
            # 确保连接被关闭
            try:
                conn.close()
            except Exception:
                pass
    def _safe_delegate_work(self, *args) -> None:
        """安全地委托工作到线程池，隔离异常"""
        try:
            delegate_work_to_pool(*args[:-1])  # 移除最后一个参数(index)
            index = args[-1]
            logger.debug(
                'Dispatched work#{0}.{1}.{2} to worker#{3}'.format(
                    args[3].fileno(), self.idd, self._total, index,
                ),
            )
        except Exception as e:
            logger.error('Error delegating work to pool: %s', str(e))
            logger.debug('Exception details: %s', traceback.format_exc())
            record_exception('acceptor_delegate_work_error', {
                'error': str(e),
                'traceback': traceback.format_exc(),
                'worker_index': args[-1],
                'client_addr': str(args[4])
            })
            # 确保连接被关闭
            try:
                args[3].close()
            except Exception:
                pass
    def _safe_start_threaded_work(self, *args) -> None:
        """安全地启动线程工作，隔离异常"""
        try:
            _, thread = start_threaded_work(*args)
            logger.debug(
                'Started work#{0}.{1}.{2} in thread#{3}'.format(
                    args[1].fileno(), self.idd, self._total, thread.ident,
                ),
            )
        except Exception as e:
            logger.error('Error starting threaded work: %s', str(e))
            logger.debug('Exception details: %s', traceback.format_exc())
            record_exception('acceptor_start_threaded_work_error', {
                'error': str(e),
                'traceback': traceback.format_exc(),
                'client_addr': str(args[2])
            })
            # 确保连接被关闭
            try:
                args[1].close()
            except Exception:
                pass

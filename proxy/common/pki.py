# -*- coding: utf-8 -*-
"""
    proxy.py
    ~~~~~~~~
    ⚡⚡⚡ Fast, Lightweight, Pluggable, TLS interception capable proxy server focused on
    Network monitoring, controls & Application development, testing, debugging.

    :copyright: (c) 2013-present by Abhinav Singh and contributors.
    :license: BSD, see LICENSE for more details.

    .. spelling::

       pki
"""
import os
import sys
import time
import uuid
import logging
import argparse
import tempfile
import contextlib
import subprocess
import traceback
from typing import List, Tuple, Optional, Generator

from .utils import bytes_
from .version import __version__
from .constants import COMMA
from .exception_monitor import record_exception


logger = logging.getLogger(__name__)


DEFAULT_CONFIG = b'''[ req ]
#default_bits		= 2048
#default_md		    = sha256
#default_keyfile 	= privkey.pem
distinguished_name	= req_distinguished_name
attributes		    = req_attributes

[ req_distinguished_name ]
countryName			    = Country Name (2 letter code)
countryName_min			= 2
countryName_max			= 2
stateOrProvinceName		= State or Province Name (full name)
localityName			= Locality Name (eg, city)
organizationName		= Organization Name (eg, company)
organizationalUnitName	= Organizational Unit Name (eg, section)
commonName			    = Common Name (eg, fully qualified host name)
commonName_max			= 64
emailAddress			= Email Address
emailAddress_max		= 64

[ req_attributes ]
challengePassword		= A challenge password
challengePassword_min	= 4
challengePassword_max	= 20'''


def remove_passphrase(
        key_in_path: str,
        password: str,
        key_out_path: str,
        timeout: int = 10,
        openssl: str = 'openssl',
        max_retries: int = 3,
) -> bool:
    """Remove passphrase from a private key with retry logic."""
    try:
        # 确保目录存在
        os.makedirs(os.path.dirname(key_out_path), exist_ok=True)
        
        # 验证输入文件存在
        if not os.path.exists(key_in_path):
            logger.error('Input key file not found: %s', key_in_path)
            return False
            
        command = [
            openssl, 'rsa',
            '-passin', 'pass:%s' % password,
            '-in', key_in_path,
            '-out', key_out_path,
        ]
        
        success = run_openssl_command(command, timeout, max_retries)
        
        if success:
            logger.debug('Successfully removed passphrase from key: %s -> %s', key_in_path, key_out_path)
            return True
        else:
            logger.error('Failed to remove passphrase from key: %s', key_in_path)
            # 清理可能部分生成的文件
            if os.path.exists(key_out_path):
                try:
                    os.unlink(key_out_path)
                except Exception as e:
                    logger.warning('Failed to clean up partial key file: %s - %s', key_out_path, str(e))
            return False
            
    except Exception as e:
        logger.error('Unexpected error removing passphrase: %s - %s', key_in_path, str(e))
        logger.debug('Exception details: %s', traceback.format_exc())
        
        # 记录异常统计
        record_exception('remove_passphrase_error', {
            'key_in_path': key_in_path,
            'key_out_path': key_out_path,
            'error': str(e),
            'traceback': traceback.format_exc()
        })
        
        # 清理可能部分生成的文件
        if os.path.exists(key_out_path):
            try:
                os.unlink(key_out_path)
            except Exception as cleanup_e:
                logger.warning('Failed to clean up key file: %s - %s', key_out_path, str(cleanup_e))
        
        return False


def gen_private_key(
        key_path: str,
        password: str,
        bits: int = 2048,
        timeout: int = 10,
        openssl: str = 'openssl',
        max_retries: int = 3,
) -> bool:
    """Generates a private key with retry logic."""
    try:
        # 确保目录存在
        os.makedirs(os.path.dirname(key_path), exist_ok=True)
        
        command = [
            openssl, 'genrsa', '-aes256',
            '-passout', 'pass:%s' % password,
            '-out', key_path, str(bits),
        ]
        
        success = run_openssl_command(command, timeout, max_retries)
        
        if success:
            logger.debug('Successfully generated private key: %s', key_path)
            return True
        else:
            logger.error('Failed to generate private key: %s', key_path)
            # 清理可能部分生成的文件
            if os.path.exists(key_path):
                try:
                    os.unlink(key_path)
                except Exception as e:
                    logger.warning('Failed to clean up partial private key file: %s - %s', key_path, str(e))
            return False
            
    except Exception as e:
        logger.error('Unexpected error generating private key: %s - %s', key_path, str(e))
        logger.debug('Exception details: %s', traceback.format_exc())
        
        # 记录异常统计
        record_exception('gen_private_key_error', {
            'key_path': key_path,
            'bits': bits,
            'error': str(e),
            'traceback': traceback.format_exc()
        })
        
        # 清理可能部分生成的文件
        if os.path.exists(key_path):
            try:
                os.unlink(key_path)
            except Exception as cleanup_e:
                logger.warning('Failed to clean up private key file: %s - %s', key_path, str(cleanup_e))
        
        return False


def gen_public_key(
        public_key_path: str,
        private_key_path: str,
        private_key_password: str,
        subject: str,
        alt_subj_names: Optional[List[str]] = None,
        extended_key_usage: Optional[str] = None,
        validity_in_days: int = 365,
        timeout: int = 10,
        openssl: str = 'openssl',
        max_retries: int = 3,
) -> bool:
    """For a given private key, generates a corresponding public key with retry logic."""
    try:
        # 确保目录存在
        os.makedirs(os.path.dirname(public_key_path), exist_ok=True)
        
        with ssl_config(alt_subj_names, extended_key_usage) as (config_path, has_extension):
            command = [
                openssl, 'req', '-new', '-x509', '-sha256',
                '-days', str(validity_in_days), '-subj', subject,
                '-passin', 'pass:%s' % private_key_password,
                '-config', config_path,
                '-key', private_key_path, '-out', public_key_path,
            ]
            if has_extension:
                command.extend([
                    '-extensions', 'PROXY',
                ])
            
            success = run_openssl_command(command, timeout, max_retries)
            
            if success:
                logger.debug('Successfully generated public key: %s', public_key_path)
                return True
            else:
                logger.error('Failed to generate public key: %s', public_key_path)
                # 清理可能部分生成的文件
                if os.path.exists(public_key_path):
                    try:
                        os.unlink(public_key_path)
                    except Exception as e:
                        logger.warning('Failed to clean up partial public key file: %s - %s', public_key_path, str(e))
                return False
                
    except Exception as e:
        logger.error('Unexpected error generating public key: %s - %s', public_key_path, str(e))
        logger.debug('Exception details: %s', traceback.format_exc())
        
        # 记录异常统计
        record_exception('gen_public_key_error', {
            'public_key_path': public_key_path,
            'subject': subject,
            'error': str(e),
            'traceback': traceback.format_exc()
        })
        
        # 清理可能部分生成的文件
        if os.path.exists(public_key_path):
            try:
                os.unlink(public_key_path)
            except Exception as cleanup_e:
                logger.warning('Failed to clean up public key file: %s - %s', public_key_path, str(cleanup_e))
        
        return False


def gen_csr(
        csr_path: str,
        key_path: str,
        password: str,
        crt_path: str,
        timeout: int = 10,
        openssl: str = 'openssl',
        max_retries: int = 3,
) -> bool:
    """Generates a CSR based upon existing certificate and key file with retry logic."""
    try:
        # 确保目录存在
        os.makedirs(os.path.dirname(csr_path), exist_ok=True)
        
        # 验证输入文件存在
        if not os.path.exists(key_path):
            logger.error('Key file not found: %s', key_path)
            return False
        if not os.path.exists(crt_path):
            logger.error('Certificate file not found: %s', crt_path)
            return False
            
        command = [
            openssl, 'x509', '-x509toreq',
            '-passin', 'pass:%s' % password,
            '-in', crt_path, '-signkey', key_path,
            '-out', csr_path,
        ]
        
        success = run_openssl_command(command, timeout, max_retries)
        
        if success:
            logger.debug('Successfully generated CSR: %s', csr_path)
            return True
        else:
            logger.error('Failed to generate CSR: %s', csr_path)
            # 清理可能部分生成的文件
            if os.path.exists(csr_path):
                try:
                    os.unlink(csr_path)
                except Exception as e:
                    logger.warning('Failed to clean up partial CSR file: %s - %s', csr_path, str(e))
            return False
            
    except Exception as e:
        logger.error('Unexpected error generating CSR: %s - %s', csr_path, str(e))
        logger.debug('Exception details: %s', traceback.format_exc())
        
        # 记录异常统计
        record_exception('gen_csr_error', {
            'csr_path': csr_path,
            'key_path': key_path,
            'crt_path': crt_path,
            'error': str(e),
            'traceback': traceback.format_exc()
        })
        
        # 清理可能部分生成的文件
        if os.path.exists(csr_path):
            try:
                os.unlink(csr_path)
            except Exception as cleanup_e:
                logger.warning('Failed to clean up CSR file: %s - %s', csr_path, str(cleanup_e))
        
        return False


def sign_csr(
        csr_path: str,
        crt_path: str,
        ca_key_path: str,
        ca_key_password: str,
        ca_crt_path: str,
        serial: str,
        alt_subj_names: Optional[List[str]] = None,
        extended_key_usage: Optional[str] = None,
        validity_in_days: int = 365,
        timeout: int = 10,
        openssl: str = 'openssl',
        max_retries: int = 3,
) -> bool:
    """Sign a CSR using CA key and certificate with retry logic."""
    try:
        # 确保目录存在
        os.makedirs(os.path.dirname(crt_path), exist_ok=True)
        
        # 验证输入文件存在
        if not os.path.exists(csr_path):
            logger.error('CSR file not found: %s', csr_path)
            return False
        if not os.path.exists(ca_key_path):
            logger.error('CA key file not found: %s', ca_key_path)
            return False
        if not os.path.exists(ca_crt_path):
            logger.error('CA certificate file not found: %s', ca_crt_path)
            return False
            
        with ext_file(alt_subj_names, extended_key_usage) as extension_path:
            command = [
                openssl, 'x509', '-req', '-sha256',
                '-CA', ca_crt_path,
                '-CAkey', ca_key_path,
                '-passin', 'pass:%s' % ca_key_password,
                '-set_serial', serial,
                '-days', str(validity_in_days),
                '-extfile', extension_path,
                '-in', csr_path,
                '-out', crt_path,
            ]
            
            success = run_openssl_command(command, timeout, max_retries)
            
            if success:
                logger.debug('Successfully signed CSR: %s -> %s', csr_path, crt_path)
                return True
            else:
                logger.error('Failed to sign CSR: %s', csr_path)
                # 清理可能部分生成的文件
                if os.path.exists(crt_path):
                    try:
                        os.unlink(crt_path)
                    except Exception as e:
                        logger.warning('Failed to clean up partial signed certificate file: %s - %s', crt_path, str(e))
                return False
                
    except Exception as e:
        logger.error('Unexpected error signing CSR: %s - %s', csr_path, str(e))
        logger.debug('Exception details: %s', traceback.format_exc())
        
        # 记录异常统计
        record_exception('sign_csr_error', {
            'csr_path': csr_path,
            'crt_path': crt_path,
            'ca_key_path': ca_key_path,
            'ca_crt_path': ca_crt_path,
            'error': str(e),
            'traceback': traceback.format_exc()
        })
        
        # 清理可能部分生成的文件
        if os.path.exists(crt_path):
            try:
                os.unlink(crt_path)
            except Exception as cleanup_e:
                logger.warning('Failed to clean up signed certificate file: %s - %s', crt_path, str(cleanup_e))
        
        return False


def get_ext_config(
        alt_subj_names: Optional[List[str]] = None,
        extended_key_usage: Optional[str] = None,
) -> bytes:
    config = b''
    # Add SAN extension
    if alt_subj_names is not None and len(alt_subj_names) > 0:
        alt_names = []
        for cname in alt_subj_names:
            alt_names.append(b'DNS:%s' % bytes_(cname))
        config += b'\nsubjectAltName=' + COMMA.join(alt_names)
    # Add extendedKeyUsage section
    if extended_key_usage is not None:
        config += b'\nextendedKeyUsage=' + bytes_(extended_key_usage)
    return config


@contextlib.contextmanager
def ext_file(
        alt_subj_names: Optional[List[str]] = None,
        extended_key_usage: Optional[str] = None,
) -> Generator[str, None, None]:
    # Write config to temp file
    config_path = os.path.join(tempfile.gettempdir(), uuid.uuid4().hex)
    with open(config_path, 'wb') as cnf:
        cnf.write(
            get_ext_config(alt_subj_names, extended_key_usage),
        )

    yield config_path

    # Delete temp file
    os.remove(config_path)


@contextlib.contextmanager
def ssl_config(
        alt_subj_names: Optional[List[str]] = None,
        extended_key_usage: Optional[str] = None,
) -> Generator[Tuple[str, bool], None, None]:
    config = DEFAULT_CONFIG

    has_extension = False
    if (alt_subj_names is not None and len(alt_subj_names) > 0) or \
            extended_key_usage is not None:
        has_extension = True
        config += b'\n[PROXY]'

    # Add custom extensions
    config += get_ext_config(alt_subj_names, extended_key_usage)

    # Write config to temp file
    config_path = os.path.join(tempfile.gettempdir(), uuid.uuid4().hex)
    with open(config_path, 'wb') as cnf:
        cnf.write(config)

    yield config_path, has_extension

    # Delete temp file
    os.remove(config_path)


def run_openssl_command(command: List[str], timeout: int, max_retries: int = 3, retry_delay: float = 0.5) -> bool:
    """Run OpenSSL command with retry logic."""
    for attempt in range(max_retries):
        try:
            cmd = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            stdout, stderr = cmd.communicate(timeout=timeout)
            
            if cmd.returncode == 0:
                return True
            
            logger.warning(
                'OpenSSL command failed (attempt %d/%d): %s',
                attempt + 1, max_retries, ' '.join(command)
            )
            logger.debug('stdout: %s', stdout)
            logger.debug('stderr: %s', stderr)
            
            # 记录异常统计
            record_exception('openssl_command_failed', {
                'command': ' '.join(command),
                'returncode': cmd.returncode,
                'stdout': stdout,
                'stderr': stderr,
                'attempt': attempt + 1,
                'max_retries': max_retries
            })
            
            # 如果不是最后一次尝试，等待后重试
            if attempt < max_retries - 1:
                time.sleep(retry_delay)
                retry_delay *= 2  # 指数退避
                
        except subprocess.TimeoutExpired:
            logger.warning(
                'OpenSSL command timed out (attempt %d/%d): %s',
                attempt + 1, max_retries, ' '.join(command)
            )
            cmd.kill()
            cmd.communicate()  # 清理子进程
            
            # 记录异常统计
            record_exception('openssl_command_timeout', {
                'command': ' '.join(command),
                'timeout': timeout,
                'attempt': attempt + 1,
                'max_retries': max_retries
            })
            
            if attempt < max_retries - 1:
                time.sleep(retry_delay)
                retry_delay *= 2
                
        except Exception as e:
            logger.error(
                'Unexpected error running OpenSSL command (attempt %d/%d): %s - %s',
                attempt + 1, max_retries, ' '.join(command), str(e)
            )
            logger.debug('Exception details: %s', traceback.format_exc())
            
            # 记录异常统计
            record_exception('openssl_command_unexpected_error', {
                'command': ' '.join(command),
                'error': str(e),
                'traceback': traceback.format_exc(),
                'attempt': attempt + 1,
                'max_retries': max_retries
            })
            
            if attempt < max_retries - 1:
                time.sleep(retry_delay)
                retry_delay *= 2
    
    logger.error('OpenSSL command failed after %d attempts: %s', max_retries, ' '.join(command))
    return False


if __name__ == '__main__':
    available_actions = (
        'remove_passphrase', 'gen_private_key', 'gen_public_key',
        'gen_csr', 'sign_csr',
    )

    parser = argparse.ArgumentParser(
        description='proxy.py v%s : PKI Utility' % __version__,
    )
    parser.add_argument(
        'action',
        type=str,
        default=None,
        help='Valid actions: ' + ', '.join(available_actions),
    )
    parser.add_argument(
        '--password',
        type=str,
        default='proxy.py',
        help='Password to use for encryption. Default: proxy.py',
    )
    parser.add_argument(
        '--private-key-path',
        type=str,
        default=None,
        help='Private key path',
    )
    parser.add_argument(
        '--public-key-path',
        type=str,
        default=None,
        help='Public key path',
    )
    parser.add_argument(
        '--subject',
        type=str,
        default='/CN=localhost',
        help='Subject to use for public key generation. Default: /CN=localhost',
    )
    parser.add_argument(
        '--csr-path',
        type=str,
        default=None,
        help='CSR file path.  Use with gen_csr and sign_csr action.',
    )
    parser.add_argument(
        '--crt-path',
        type=str,
        default=None,
        help='Signed certificate path.  Use with sign_csr action.',
    )
    parser.add_argument(
        '--hostname',
        type=str,
        default=None,
        help='Alternative subject names to use during CSR signing.',
    )
    parser.add_argument(
        '--openssl',
        type=str,
        default='openssl',
        help='Path to openssl binary.  By default, we assume openssl is in your PATH',
    )
    args = parser.parse_args(sys.argv[1:])

    # Validation
    if args.action not in available_actions:
        logger.error(
            'Invalid --action. Valid values ' +
            ', '.join(available_actions),
        )
        sys.exit(1)
    if args.action in ('gen_private_key', 'gen_public_key') and \
            args.private_key_path is None:
        logger.error('--private-key-path is required for ' + args.action)
        sys.exit(1)
    if args.action == 'gen_public_key' and \
            args.public_key_path is None:
        logger.error(
            '--public-key-file is required for private key generation',
        )
        sys.exit(1)

    # Execute
    if args.action == 'gen_private_key':
        gen_private_key(
            args.private_key_path,
            args.password, openssl=args.openssl,
        )
    elif args.action == 'gen_public_key':
        gen_public_key(
            args.public_key_path, args.private_key_path,
            args.password, args.subject, openssl=args.openssl,
        )
    elif args.action == 'remove_passphrase':
        remove_passphrase(
            args.private_key_path, args.password,
            args.private_key_path, openssl=args.openssl,
        )
    elif args.action == 'gen_csr':
        gen_csr(
            args.csr_path,
            args.private_key_path,
            args.password,
            args.public_key_path,
            openssl=args.openssl,
        )
    elif args.action == 'sign_csr':
        sign_csr(
            args.csr_path, args.crt_path, args.private_key_path, args.password,
            args.public_key_path, str(int(time.time())), alt_subj_names=[args.hostname],
            openssl=args.openssl,
        )

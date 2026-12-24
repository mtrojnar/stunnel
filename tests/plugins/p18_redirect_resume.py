"""stunnel client-server tests"""

import logging
import os
import pathlib
import socket
from plugin_collection import Plugin, ERR_CONN_RESET
from maketest import (
    Config,
    StunnelAcceptConnect
)

class StunnelTest(StunnelAcceptConnect):
    """Base class for stunnel client-server tests."""

    def __init__(self, cfg: Config, logger: logging.Logger):
        super().__init__(cfg, logger)
        self.params.services = ['server', 'client']
        self.params.conn_num = 3
        self.events.count = 2
        self.events.skip = [
            "FORK"
        ]


class ResumeRedirectWrongCert(StunnelTest):
    """Checking if redirect TLS client connections works properly when the session is resumed.
       Redirect TLS client connections on certificate-based authentication failures.
       Exactly 2 "TLS accepted: previous session reused" logs for [server] services are expected,
       because the client presents the wrong certificate.
    """

    def __init__(self, cfg: Config, logger: logging.Logger):
        super().__init__(cfg, logger)
        self.params.description = '181. Session resumption and redirect (wrong certificate)'
        self.events.count = 2
        self.events.success = [
            "TLS accepted: previous session reused"
        ]
        self.events.failure = [
            "peer did not return a certificate",
            "bad certificate",
            "certificate verify failed",
            "unsupported protocol",
            #"TLS accepted: previous session reused",
            #"Redirecting connection",
            ERR_CONN_RESET,
            "Connection lost",
            "Client received unexpected message",
            "Server received unexpected message",
            "Something went wrong",
            "INTERNAL ERROR"
        ]


    async def prepare_client_cfgfile(
        self, cfg: Config, ports: list, service: str
    ) -> (pathlib.Path, pathlib.Path):
        """Create a configuration file for a stunnel client."""
        contents = f"""
    foreground = yes
    debug = debug
    syslog = no

    [{service}]
    client = yes
    accept = 127.0.0.1:0
    connect = 127.0.0.1:{ports[1]}
    ;cert = {cfg.certdir}/client_cert.pem
    ;wrong certificate
    cert = {cfg.certdir}/stunnel.pem
    """
        cfgfile = cfg.tempd / "stunnel_client.conf"
        cfgfile.write_text(contents, encoding="UTF-8")
        return cfgfile, os.devnull


    async def prepare_server_cfgfile(
        self, cfg: Config, port: int, service: str
    ) -> pathlib.Path:
        """Create a configuration file for a stunnel server."""
        contents = f"""
    foreground = yes
    debug = debug
    syslog = no

    [{service}]
    accept = 127.0.0.1:0
    exec = {cfg.pythondir}
    execArgs = python3 {cfg.scriptdir}/error.py
    redirect = 127.0.0.1:{port}
    cert = {cfg.certdir}/server_cert.pem
    verifyPeer = yes
    CAfile = {cfg.certdir}/PeerCerts.pem
    """
        cfgfile = cfg.tempd / "stunnel_server.conf"
        cfgfile.write_text(contents, encoding="UTF-8")
        return cfgfile


class ResumeRedirectNoCert(StunnelTest):
    """Checking if redirect TLS client connections works properly when the session is resumed.
       Redirect TLS client connections on certificate-based authentication failures.
       Exactly 2 "TLS accepted: previous session reused" logs for [server] services are expected,
       because the client does not present the any certificate.
    """

    def __init__(self, cfg: Config, logger: logging.Logger):
        super().__init__(cfg, logger)
        self.params.description = '182. Session resumption and redirect (no certificate)'
        self.events.count = 2
        self.events.success = [
            "TLS accepted: previous session reused"
        ]
        self.events.failure = [
            "peer did not return a certificate",
            "bad certificate",
            "certificate verify failed",
            "unsupported protocol",
            #"TLS accepted: previous session reused",
            #"Redirecting connection",
            ERR_CONN_RESET,
            "Connection lost",
            "Client received unexpected message",
            "Server received unexpected message",
            "Something went wrong",
            "INTERNAL ERROR"
        ]


    async def prepare_client_cfgfile(
        self, cfg: Config, ports: list, service: str
    ) -> (pathlib.Path, pathlib.Path):
        """Create a configuration file for a stunnel client."""
        contents = f"""
    foreground = yes
    debug = debug
    syslog = no

    [{service}]
    client = yes
    accept = 127.0.0.1:0
    connect = 127.0.0.1:{ports[1]}
    ;no certificate
    """
        cfgfile = cfg.tempd / "stunnel_client.conf"
        cfgfile.write_text(contents, encoding="UTF-8")
        return cfgfile, os.devnull


    async def prepare_server_cfgfile(
        self, cfg: Config, port: int, service: str
    ) -> pathlib.Path:
        """Create a configuration file for a stunnel server."""
        contents = f"""
    foreground = yes
    debug = debug
    syslog = no

    [{service}]
    accept = 127.0.0.1:0
    exec = {cfg.pythondir}
    execArgs = python3 {cfg.scriptdir}/error.py
    redirect = 127.0.0.1:{port}
    cert = {cfg.certdir}/server_cert.pem
    verifyPeer = yes
    CAfile = {cfg.certdir}/PeerCerts.pem
    """
        cfgfile = cfg.tempd / "stunnel_server.conf"
        cfgfile.write_text(contents, encoding="UTF-8")
        return cfgfile


class ResumeNoRedirectCorrectCert(StunnelTest):
    """Checking if redirect TLS client connections works properly when the session is resumed.
       Do not redirect TLS client connections on certificate-based authentication success.
       Just 2 "TLS accepted: previous session reused" log for [server] service
       is expected, because the client presents the *correct* certificate.
       HTTP client --> stunnel client --> stunnel server --> HTTP server
    """

    def __init__(self, cfg: Config, logger: logging.Logger):
        super().__init__(cfg, logger)
        self.params.description = '183. Session resumption and no redirect (valid certificate)'
        self.client_options = ''
        self.events.count = 2
        self.events.success = [
            "TLS accepted: previous session reused"
        ]
        self.events.failure = [
            "peer did not return a certificate",
            "bad certificate",
            "certificate verify failed",
            "unsupported protocol",
            #"TLS accepted: previous session reused",
            "Redirecting connection",
            ERR_CONN_RESET,
            "Connection lost",
            "Client received unexpected message",
            "Server received unexpected message",
            "Something went wrong",
            "INTERNAL ERROR"
        ]


    async def prepare_client_cfgfile(
        self, cfg: Config, ports: list, service: str
    ) -> (pathlib.Path, pathlib.Path):
        """Create a configuration file for a stunnel client."""
        contents = f"""
    foreground = yes
    debug = debug
    syslog = no

    [{service}]
    client = yes
    accept = 127.0.0.1:0
    connect = 127.0.0.1:{ports[1]}
    {self.client_options}
    cert = {cfg.certdir}/client_cert.pem
    """
        cfgfile = cfg.tempd / "stunnel_client.conf"
        cfgfile.write_text(contents, encoding="UTF-8")
        return cfgfile, os.devnull


    async def prepare_server_cfgfile(
        self, cfg: Config, port: int, service: str
    ) -> pathlib.Path:
        """Create a configuration file for a stunnel server."""
        contents = f"""
    foreground = yes
    debug = debug
    syslog = no

    [{service}]
    accept = 127.0.0.1:0
    connect = 127.0.0.1:{port}
    redirect = 127.0.0.1:0
    cert = {cfg.certdir}/server_cert.pem
    verifyPeer = yes
    CAfile = {cfg.certdir}/PeerCerts.pem
    """
        cfgfile = cfg.tempd / "stunnel_server.conf"
        cfgfile.write_text(contents, encoding="UTF-8")
        return cfgfile


class RedirectSessiond(ResumeNoRedirectCorrectCert):
    """Use a valid certificate on a redirect-enabled SNI secondary."""

    def __init__(self, cfg: Config, logger: logging.Logger, cache_port: int):
        super().__init__(cfg, logger)
        self.params.description = '184. No sessiond lookup or storage for SNI redirect'
        self.cache_port = cache_port
        self.client_options = 'sni = redirect.example\nsslVersion = TLSv1.2'
        self.events.skip += ['Incorrect version of TLS protocol', 'Invalid protocol version']
        self.events.failure += ['cache_transfer: request=(new|get)']
        # Wait through the last handshake, including any external cache writes.
        self.events.success = [r'Service \[virtual\] finished', 'Attempting to resume:']
        self.events.count = self.params.conn_num + (self.params.conn_num - 1)

    async def prepare_server_cfgfile(
        self, cfg: Config, port: int, service: str
    ) -> pathlib.Path:
        contents = f"""
    foreground = yes
    debug = debug
    syslog = no
    sessiond = 127.0.0.1:{self.cache_port}
    cert = {cfg.certdir}/server_cert.pem

    [{service}]
    accept = 127.0.0.1:0
    exec = {cfg.pythondir}
    execArgs = python3 {cfg.scriptdir}/error.py

    [virtual]
    sni = {service}:redirect.example
    connect = 127.0.0.1:{port}
    redirect = 127.0.0.1:0
    verifyPeer = yes
    CAfile = {cfg.certdir}/PeerCerts.pem
    """
        cfgfile = cfg.tempd / "stunnel_server.conf"
        cfgfile.write_text(contents, encoding="UTF-8")
        return cfgfile


class RedirectStunnelTest(Plugin):
    """Stunnel redirect-client-server tests
       HTTP client --> stunnel client --> stunnel server --> HTTP server or "Wrong_connection!"
    """
    # pylint: disable=too-few-public-methods

    def __init__(self):
        super().__init__()
        self.description = 'Resume redirected connection'


    async def perform_operation(self, cfg: Config, logger: logging.Logger) -> None:
        """Run tests"""
        stunnel = ResumeRedirectWrongCert(cfg, logger)
        await stunnel.test_stunnel(cfg)

        stunnel = ResumeRedirectNoCert(cfg, logger)
        await stunnel.test_stunnel(cfg)

        stunnel = ResumeNoRedirectCorrectCert(cfg, logger)
        await stunnel.test_stunnel(cfg)

        # Reserve the sessiond address locally without serving cache entries.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as cache:
            cache.bind(('127.0.0.1', 0))
            stunnel = RedirectSessiond(cfg, logger, cache.getsockname()[1])
            await stunnel.test_stunnel(cfg)

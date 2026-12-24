"""stunnel client-server tests"""

import asyncio
import ctypes
import ctypes.util
import logging
import os
import pathlib
import re
import select
import socket
import ssl
import sys
from plugin_collection import LogEvent, Plugin, ERR_CONN_RESET
from maketest import (
    Config,
    OutputError,
    PROCESS_TIMEOUT,
    StunnelAcceptConnect,
    TestConnection
)


SECONDARY_NAME = 'sni.mydomain.com'
SESSIOND_VERIFIED = 'sessiond eviction verified'
DISABLED_SESSIOND_VERIFIED = 'disabled sessiond verified'
REPLAY_VERIFIED = 'SNI replay rejected'
CLIENT_AUTH_VERIFIED = 'SNI client-auth policy verified'
TICKET_KEY_VERIFIED = 'SNI ticket key policy verified'
RENEGOTIATION_VERIFIED = 'TLS 1.2 SNI renegotiation verified'
TLS_POLICY_VERIFIED = 'SNI TLS policy verified'


async def report_error(cfg, message):
    """Record a diagnostic error in the results log."""
    await cfg.mainq.put(LogEvent(etype='log', level=40, log=message))


class StunnelTest(StunnelAcceptConnect):
    """Base class for stunnel client-server tests."""

    def __init__(self, cfg: Config, logger: logging.Logger):
        super().__init__(cfg, logger)
        self.params.services = ['server_virtual', 'client']
        self.params.conn_num = 3


class SNIPSKResume(StunnelTest):
    """Resume a session obtained with static PSK authentication on an SNI
       virtual service.  OpenSSL reports every TLS 1.3 connection accepted
       with a static PSK as resumption and issues session tickets that
       record no SNI, so resumption must be routed by the ClientHello SNI
       like a full handshake instead of being rejected as an SNI change.
       We expect all 3 connections to be redirected to the virtual service
       ("SNI: switched to service") and the last 2 connections to be
       resumed ("TLS accepted: previous session reused").
       This resumption does not work for the FORK threading model.
    """

    def __init__(self, cfg: Config, logger: logging.Logger):
        super().__init__(cfg, logger)
        self.params.description = '341. Resume a static PSK session on an SNI virtual service'
        self.hostname = SECONDARY_NAME
        self.primary_keys = 'psk2.txt' if 'EARLY_SNI' in cfg.tls_features else 'secrets.txt'
        # Late SNI needs tickets to resume a secondary service. stunnel
        # disables them by default with OpenSSL older than 1.1.1.
        self.server_options = 'options = -NO_TICKET'
        self.client_options = ''
        self.secondary_options = ''
        self.events.skip = [
            "FORK"
        ]
        self.events.count = 5
        self.events.success = [
            "TLS accepted: previous session reused",
            "SNI: switched to service"
        ]
        self.events.failure = [
            "SNI: hostname changed during handshake",
            "peer did not return a certificate",
            "bad certificate",
            "certificate verify failed",
            "unsupported protocol",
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
    sni = {self.hostname}
    {self.client_options}
    PSKsecrets = {cfg.certdir}/psk1.txt
    """
        cfgfile = cfg.tempd / "stunnel_client.conf"
        cfgfile.write_text(contents, encoding="UTF-8")
        return cfgfile, os.devnull


    async def prepare_server_cfgfile(
        self, cfg: Config, port: int, service: str
    ) -> pathlib.Path:
        """Only the virtual service needs the client's identity with early SNI."""
        contents = f"""
    foreground = yes
    debug = debug
    syslog = no

    {self.server_options}

    [{service}]
    accept = 127.0.0.1:0
    PSKsecrets = {cfg.certdir}/{self.primary_keys}
    {self.primary_endpoint(cfg, port)}

    [sni]
    connect = 127.0.0.1:{port}
    sni = server_virtual:*.mydomain.com
    PSKsecrets = {cfg.certdir}/secrets.txt
    {self.secondary_options}
    """
        cfgfile = cfg.tempd / "stunnel_server.conf"
        cfgfile.write_text(contents, encoding="UTF-8")
        return cfgfile


    def primary_endpoint(self, cfg: Config, port: int) -> str:
        return f'exec = {cfg.pythondir}\nexecArgs = python3 {cfg.scriptdir}/error.py'


class SNIContextResume(SNIPSKResume):
    """Inspect independently negotiated TLS 1.2 sessions and same-name resumptions."""

    def __init__(self, cfg, logger, number, hostname, tickets, contexts):
        super().__init__(cfg, logger)
        self.hostname = hostname
        if hostname != SECONDARY_NAME:
            self.primary_keys = 'psk1.txt'
        self.client_options = 'sslVersion = TLSv1.2'
        option = '-NO_TICKET' if tickets else 'NO_TICKET'
        self.server_options = f'sslVersionMax = TLSv1.3\noptions = {option}'
        kind = 'ticket' if tickets else 'session ID'
        self.params.description = f'{number}. SNI {kind} context for {hostname or "(absent)"}'
        self.contexts = contexts  # name -> context observed on a negotiated session
        self.tickets = tickets
        self.received_ticket = False
        self.context_count = 0
        self.cache_items = 0
        self.cache_checked = False
        self.reused = 0
        self.events.skip += ['Incorrect version of TLS protocol', 'Invalid protocol version']
        self.events.count = 1
        self.events.success = []

    def missing_events(self):
        return (f'SNI {self.hostname!r}: contexts {self.context_count}/{self.params.conn_num},'
                f' resumptions {self.reused}/2, ticket received={self.received_ticket}'
                f' (expected {self.tickets}), cache entries={self.cache_items} (expected >0)')

    def primary_endpoint(self, cfg: Config, port: int) -> str:
        if self.hostname == SECONDARY_NAME:
            return super().primary_endpoint(cfg, port)
        return f'connect = 127.0.0.1:{port}'

    async def parse_event(self, evt):
        if 'SNI session ID context:' in evt.log:
            context = evt.log.partition('SNI session ID context:')[2].strip(" '")
            expected = self.contexts.get(self.hostname)
            changed = expected is not None and expected != context
            shared = expected is None and context in self.contexts.values()
            if not context or changed or shared:
                await report_error(self.cfg,
                    f'[{self.params.description}] Unexpected context'
                    f' {context!r} for {self.hostname!r};'
                    f' observed {self.contexts!r}')
                return 'failed'
            self.contexts[self.hostname] = context
            self.context_count += 1
            if self.context_count == self.params.conn_num and self.reused != 2:
                await report_error(self.cfg,
                    f'[{self.params.description}] Expected 2 resumptions'
                    f' for {self.hostname!r}, observed {self.reused}')
                return 'failed'
        if 'TLS state (connect): SSLv3/TLS read server session ticket' in evt.log:
            self.received_ticket = True
            if not self.tickets:
                await report_error(self.cfg,
                    f'[{self.params.description}] Received a ticket with'
                    f' NO_TICKET configured for {self.hostname!r}')
                return 'failed'
        if 'TLS accepted: previous session reused' in evt.log:
            self.reused += 1
        match = re.search(r'(\d+) internal session cache item\(s\)', evt.log)
        if match:
            self.cache_items = max(self.cache_items, int(match.group(1)))
        if (self.context_count == self.params.conn_num and self.reused == 2
                and self.received_ticket == self.tickets):
            if not self.cache_items:
                if not self.cache_checked:
                    await report_error(self.cfg,
                        f'[{self.params.description}] Expected internal'
                        f' session cache entries for {self.hostname!r},'
                        f' observed none')
                    self.cache_checked = True
                return 'failed'
            self.events.count = 0
        return await super().parse_event(evt)


def client_context(version, certfile=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = version
    ctx.maximum_version = version
    if certfile is not None:
        ctx.load_cert_chain(certfile=str(certfile))
    return ctx


async def run_connections(test, port, details, scenario, *args):
    """Run a blocking TLS scenario while the harness handles the backend."""
    description = test.params.description
    await test.cfg.mainq.put(LogEvent(
        etype='log', level=20,
        log=f'[start_connections] {description}: listener port {port}, {details}'))
    for idx in range(test.params.conn_num):
        test.conns.by_id[idx] = TestConnection(idx=idx, port=port, peer=None)
    try:
        records = await asyncio.get_running_loop().run_in_executor(
            None, scenario, *args)
    except Exception as err:
        raise OutputError(
            f'{description} on port {port}: {type(err).__name__}: {err}') from err
    for record in records:
        await test.cfg.mainq.put(LogEvent(
            etype='log', level=20,
            log=f'[start_connections] {description}: {record}'))


class SNICrossResume(StunnelAcceptConnect):
    """Verify that a session cannot be resumed under another SNI name."""

    def __init__(self, cfg: Config, logger: logging.Logger, number: int,
                 tickets: bool, tls13=False):
        super().__init__(cfg, logger)
        self.params.services = ['server_virtual']
        self.params.conn_num = 6
        self.tickets = tickets
        self.tls13 = tls13
        self.secondary_options = ''
        self.version = 'TLSv1.3' if tls13 else 'TLSv1.2'
        kind = 'ticket' if tickets else 'session ID'
        version = 'TLS 1.3 ' if tls13 else ''
        self.params.description = (
            f'{number}. Reject cross-name SNI {version}{kind} resumption')
        self.events.skip = [
            'Incorrect version of TLS protocol',
            'Invalid protocol version'
        ]
        if not tickets:
            self.events.skip.append('FORK')
        self.events.success = [REPLAY_VERIFIED]
        self.events.failure = [
            'Something went wrong'
        ]
        self.events.count = 1

    async def prepare_server_cfgfile(
        self, cfg: Config, port: int, service: str
    ) -> pathlib.Path:
        option = '-NO_TICKET' if (self.tickets or self.tls13) else 'NO_TICKET'
        contents = f"""
    foreground = yes
    debug = debug
    syslog = no
    sslVersion = {self.version}
    options = {option}

    [{service}]
    accept = 127.0.0.1:0
    cert = {cfg.certdir}/server_cert.pem
    connect = 127.0.0.1:{port}

    [sni]
    sni = {service}:*.mydomain.com
    cert = {cfg.certdir}/server_cert.pem
    connect = 127.0.0.1:{port}
    {self.secondary_options}
    """
        cfgfile = cfg.tempd / "stunnel_server.conf"
        cfgfile.write_text(contents, encoding="UTF-8")
        return cfgfile

    @staticmethod
    def exchange(ctx, port, hostname, session, idx):
        with socket.create_connection(('127.0.0.1', port), timeout=10) as raw:
            with ctx.wrap_socket(raw, server_hostname=hostname, session=session) as tls:
                tls.settimeout(5)
                tls.sendall(f'Hello {idx}\n'.encode('UTF-8'))
                response = b''
                while len(response) < 7:
                    chunk = tls.recv(64)
                    if not chunk:
                        break
                    response += chunk
                if response != b'There!\n':
                    raise RuntimeError(
                        f'SNI {hostname!r} received response {response!r}')
                info = {
                    'reused': tls.session_reused,
                    'id': tls.session.id,
                    'has_ticket': bool(tls.session.has_ticket),
                    'session': tls.session,
                    'version': tls.version(),
                    'cipher': tls.cipher()[0],
                }
                # Cleanly close so OpenSSL keeps the server's cached session.
                try:
                    tls.unwrap().close()
                except (OSError, ssl.SSLError):
                    pass
                return info

    def run_replays(self, port):
        version = (ssl.TLSVersion.TLSv1_3 if self.tls13
                   else ssl.TLSVersion.TLSv1_2)
        ctx = client_context(version)
        if not self.tickets:
            ctx.options |= ssl.OP_NO_TICKET
        records = []
        idx = 0
        for source, target in (
            ('sni.mydomain.com', 'alias.example'),
            ('primary.example', 'sni.mydomain.com'),
        ):
            first = self.exchange(ctx, port, source, None, idx)
            idx += 1
            if first['version'] != self.version:
                raise RuntimeError(
                    f'SNI {source!r} negotiated {first["version"]!r},'
                    f' expected {self.version!r}')
            if first['reused']:
                raise RuntimeError(
                    f'Initial connection to SNI {source!r} unexpectedly resumed')
            if first['has_ticket'] != self.tickets:
                raise RuntimeError(
                    f'SNI {source!r} ticket={first["has_ticket"]},'
                    f' expected {self.tickets}')
            session = first['session']
            same = self.exchange(ctx, port, source, session, idx)
            idx += 1
            if same['version'] != self.version:
                raise RuntimeError(
                    f'SNI {source!r} negotiated {same["version"]!r},'
                    f' expected {self.version!r}')
            if not same['reused']:
                raise RuntimeError(
                    f'Same-name resumption failed for SNI {source!r}')
            cross = self.exchange(ctx, port, target, session, idx)
            idx += 1
            if cross['version'] != self.version:
                raise RuntimeError(
                    f'SNI {target!r} negotiated {cross["version"]!r},'
                    f' expected {self.version!r}')
            if cross['reused']:
                raise RuntimeError(
                    f'Session from SNI {source!r} resumed under {target!r}')
            if cross['id'] == session.id:
                raise RuntimeError(
                    f'Cross-name connection reused session ID from {source!r}')
            records.append({
                'source': source,
                'target': target,
                'version': cross['version'],
            })
        return records

    async def start_connections(self, cfgfile, port):
        await run_connections(
            self, port, f'{self.version}, tickets={self.tickets}',
            self.run_replays, port)
        await self.cfg.mainq.put(LogEvent(
            etype='output_event', level=30,
            log=f'[sni-replay] {REPLAY_VERIFIED}'))


class SNIClientAuthResume(StunnelAcceptConnect):
    """Verify TLS 1.3 cross-SNI replay enforces per-service client auth."""

    def __init__(self, cfg: Config, logger: logging.Logger, number: int,
                 description: str, primary_options: list,
                 secondary_options: list):
        super().__init__(cfg, logger)
        self.params.services = ['server_virtual']
        self.params.conn_num = 6
        self.params.description = f'{number}. {description}'
        self.primary_options = primary_options
        self.secondary_options = secondary_options
        self.server_certfile = cfg.certdir / 'server_cert.pem'
        self.verified = CLIENT_AUTH_VERIFIED
        self.output_tag = 'sni-client-auth'
        self.events.skip = [
            'Incorrect version of TLS protocol',
            'Invalid protocol version'
        ]
        self.events.success = [CLIENT_AUTH_VERIFIED]
        self.events.failure = ['Something went wrong']
        self.events.count = 1

    @staticmethod
    def option_lines(options):
        return ''.join(f'    {option}\n' for option in options)

    async def prepare_server_cfgfile(
        self, cfg: Config, port: int, service: str
    ) -> pathlib.Path:
        contents = f"""
    foreground = yes
    debug = debug
    syslog = no
    sslVersion = TLSv1.3

    [{service}]
    accept = 127.0.0.1:0
    cert = {self.server_certfile}
{self.option_lines(self.primary_options)}    connect = 127.0.0.1:{port}

    [sni]
    sni = {service}:*.mydomain.com
    cert = {self.server_certfile}
    reset = no
{self.option_lines(self.secondary_options)}    connect = 127.0.0.1:{port}
    """
        cfgfile = cfg.tempd / "stunnel_server.conf"
        cfgfile.write_text(contents, encoding="UTF-8")
        return cfgfile

    @staticmethod
    def assert_new_session(info, phase, hostname):
        if info['version'] != 'TLSv1.3':
            raise RuntimeError(
                f'{phase}: SNI {hostname!r} negotiated {info["version"]!r},'
                f' expected TLSv1.3')
        if info['reused']:
            raise RuntimeError(
                f'{phase}: initial connection to SNI {hostname!r}'
                f' unexpectedly resumed')
        if not info['has_ticket']:
            raise RuntimeError(
                f'{phase}: SNI {hostname!r} did not receive a TLS 1.3 ticket')

    @staticmethod
    def assert_resumed_info(info, phase, hostname):
        if info['version'] != 'TLSv1.3':
            raise RuntimeError(
                f'{phase}: SNI {hostname!r} negotiated {info["version"]!r},'
                f' expected TLSv1.3')
        if not info['reused']:
            raise RuntimeError(
                f'{phase}: same-name resumption failed for SNI {hostname!r}')

    @staticmethod
    def connect_rejected(ctx, port, hostname, session, phase, expected_alert):
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=10) as raw:
                with ctx.wrap_socket(raw, server_hostname=hostname, session=session) as tls:
                    # TLS 1.3 client authentication can fail after wrap_socket
                    # returns. Unread application data can cause a TCP reset
                    # that masks the alert, so wait for it without writing.
                    tls.settimeout(5)
                    data = tls.recv(1)
                    raise RuntimeError(
                        f'{phase}: SNI {hostname!r} expected {expected_alert},'
                        f' received {data!r} (reused={tls.session_reused},'
                        f' version={tls.version()})')
        except OSError as err:
            # OpenSSL 4 renamed SSLV3_ALERT_* reasons to TLS_ALERT_*.
            alias = expected_alert.replace('SSLV3_ALERT_', 'TLS_ALERT_')
            if (not isinstance(err, ssl.SSLError)
                    or getattr(err, 'reason', None) not in (expected_alert, alias)):
                raise RuntimeError(
                    f'{phase}: SNI {hostname!r} expected {expected_alert},'
                    f' received {err}') from err
            return {
                'phase': phase,
                'hostname': hostname,
                'expected': expected_alert,
                'actual': str(err),
            }

    def source_certfile(self):
        return None

    def run_scenario(self, port):
        source = 'primary.example'
        target = SECONDARY_NAME
        version = ssl.TLSVersion.TLSv1_3
        source_ctx = client_context(version, self.source_certfile())
        target_ctx = client_context(version, self.cfg.certdir / 'client_cert.pem')
        records = []

        def check_pair(ctx, hostname, full_phase, resume_phase):
            idx = len(records)
            first = SNICrossResume.exchange(ctx, port, hostname, None, idx)
            self.assert_new_session(first, full_phase, hostname)
            same = SNICrossResume.exchange(
                ctx, port, hostname, first['session'], idx + 1)
            self.assert_resumed_info(same, resume_phase, hostname)
            for phase, info in ((full_phase, first), (resume_phase, same)):
                records.append({
                    'phase': phase,
                    'hostname': hostname,
                    'version': info['version'],
                    'reused': info['reused'],
                })
            return first['session']

        session = check_pair(source_ctx, source,
            'source full handshake', 'source same-name resume')
        records.append(self.connect_rejected(
            source_ctx, port, target, None,
            'target ordinary policy check', self.expected_alert))
        records.append(self.connect_rejected(
            source_ctx, port, target, session,
            'cross-SNI replay policy check', self.expected_alert))
        check_pair(target_ctx, target,
            'target valid full handshake', 'target same-name resume')
        return records

    async def start_connections(self, cfgfile, port):
        await run_connections(
            self, port,
            f'service A {self.primary_options!r}, service B {self.secondary_options!r}',
            self.run_scenario, port)
        await self.cfg.mainq.put(LogEvent(
            etype='output_event', level=30,
            log=f'[{self.output_tag}] {self.verified}'))


class SNIRequireCertResume(SNIClientAuthResume):
    """Reject cross-SNI replay into a service requiring a client certificate.

    Additional case reported by Özgün Kültekin.
    """

    def __init__(self, cfg: Config, logger: logging.Logger, number: int):
        super().__init__(
            cfg, logger, number,
            'Require client certificate across SNI services',
            [], ['requireCert = yes'])
        self.expected_alert = 'TLSV13_ALERT_CERTIFICATE_REQUIRED'


class SNICrlResume(SNIClientAuthResume):
    """Reject cross-SNI replay that bypasses a service CRL policy.

    Additional case reported by Özgün Kültekin.
    """

    def __init__(self, cfg: Config, logger: logging.Logger, number: int):
        ca_options = [
            'verifyChain = yes',
            f'CAfile = {cfg.certdir}/CACert.pem',
        ]
        super().__init__(
            cfg, logger, number,
            'Enforce CRL policy across SNI services',
            ca_options,
            ca_options + [f'CRLfile = {cfg.certdir}/CACertCRL.pem'])
        self.expected_alert = 'SSLV3_ALERT_CERTIFICATE_REVOKED'

    def source_certfile(self):
        return self.cfg.certdir / 'revoked_cert.pem'


async def check_no_resume_context(test, log):
    context = log.partition('SNI session ID context:')[2].strip(" '")
    if not context.startswith('0000'):
        await report_error(test.cfg,
            f'[{test.params.description}] Expected random no-resume'
            f' context, observed {context!r}')
        return False
    if context in test.contexts:
        await report_error(test.cfg,
            f'[{test.params.description}] No-resume context was not'
            f' random across connections: {context!r}')
        return False
    test.contexts.append(context)
    return True


class SNINoResume(SNIPSKResume):
    """Exercise the early-SNI random context and ticket suppression branch."""

    def __init__(self, cfg: Config, logger: logging.Logger, number: int):
        super().__init__(cfg, logger)
        self.params.description = (
            f'{number}. SNI service with sessionResume disabled')
        self.client_options = 'sslVersion = TLSv1.2'
        self.server_options = 'sslVersion = TLSv1.2\noptions = -NO_TICKET'
        self.secondary_options = 'sessionResume = no'
        self.contexts = []
        self.negotiated = 0
        self.events.skip += [
            'Incorrect version of TLS protocol',
            'Invalid protocol version'
        ]
        self.events.success = []
        self.events.count = 1

    def missing_events(self):
        return (f'Expected {self.params.conn_num} distinct SNI contexts and new sessions,'
                f' observed {len(self.contexts)} contexts and {self.negotiated} new sessions')

    async def parse_event(self, evt):
        if 'TLS accepted: previous session reused' in evt.log or \
                'TLS connected: previous session reused' in evt.log:
            await report_error(self.cfg,
                f'[{self.params.description}] Resumed session with'
                f' sessionResume disabled: {evt.log}')
            return 'failed'
        if 'SNI session ID context:' in evt.log:
            if not await check_no_resume_context(self, evt.log):
                return 'failed'
        if 'TLS state (connect): SSLv3/TLS read server session ticket' in evt.log:
            await report_error(self.cfg,
                f'[{self.params.description}] Received a ticket with'
                f' sessionResume disabled for {self.hostname!r}')
            return 'failed'
        if 'TLS connected: new session negotiated' in evt.log:
            self.negotiated += 1
        if (len(self.contexts) == self.params.conn_num
                and self.negotiated == self.params.conn_num
                and self.events.count):
            self.events.count = 0
            await self.cfg.mainq.put(LogEvent(
                etype='log', level=20,
                log=f'[no-resume] {self.params.description}:'
                    f' observed {len(self.contexts)} distinct random contexts,'
                    f' {self.negotiated} new sessions, no tickets'))
        return await super().parse_event(evt)


class SNITLS13NoResume(SNICrossResume):
    """Verify TLS 1.3 disabled resumption uses random contexts and no tickets."""

    def __init__(self, cfg: Config, logger: logging.Logger, number: int):
        super().__init__(cfg, logger, number, tickets=True, tls13=True)
        self.params.description = (
            f'{number}. TLS 1.3 SNI service with sessionResume disabled')
        self.contexts = []
        self.connections_done = False
        self.secondary_options = 'sessionResume = no'
        self.events.success = []
        self.events.count = 1

    def missing_events(self):
        return (f'Expected {self.params.conn_num} distinct SNI contexts,'
                f' observed {len(self.contexts)}; connections complete={self.connections_done}')

    def run_replays(self, port):
        ctx = client_context(ssl.TLSVersion.TLSv1_3)
        session = None
        records = []
        for idx in range(self.params.conn_num):
            info = self.exchange(
                ctx, port, SECONDARY_NAME, session, idx)
            if info['version'] != 'TLSv1.3':
                raise RuntimeError(
                    f'SNI {SECONDARY_NAME!r} negotiated'
                    f' {info["version"]!r}, expected TLSv1.3')
            if info['reused']:
                raise RuntimeError(
                    f'SNI {SECONDARY_NAME!r} resumed with sessionResume'
                    f' disabled')
            if info['has_ticket']:
                raise RuntimeError(
                    f'SNI {SECONDARY_NAME!r} received a ticket with'
                    f' sessionResume disabled')
            session = info['session']
            records.append({
                'idx': idx,
                'version': info['version'],
                'reused': info['reused'],
                'has_ticket': info['has_ticket'],
            })
        return records

    async def finish_if_ready(self):
        if (self.connections_done and self.events.count
                and len(self.contexts) == self.params.conn_num):
            self.events.count = 0
            await self.cfg.mainq.put(LogEvent(
                etype='log', level=20,
                log=f'[tls13-no-resume] {self.params.description}:'
                    f' observed {len(self.contexts)} distinct random contexts,'
                    f' no tickets, no resumptions'))

    async def start_connections(self, cfgfile, port):
        await run_connections(
            self, port, 'resumption disabled', self.run_replays, port)
        self.connections_done = True
        await self.finish_if_ready()

    async def parse_event(self, evt):
        if 'SNI session ID context:' in evt.log:
            if not await check_no_resume_context(self, evt.log):
                return 'failed'
            await self.finish_if_ready()
        return await super().parse_event(evt)


def sessiond_counts(sock: socket.socket) -> dict:
    """Drain queued sessiond requests and count their packet types."""
    names = {0: 'new', 1: 'get', 2: 'remove'}
    counts = {'new': 0, 'get': 0, 'remove': 0, 'other': 0}
    sock.setblocking(False)
    while True:
        try:
            packet = sock.recv(65536)
        except BlockingIOError:
            break
        kind = names.get(packet[1], 'other') if len(packet) >= 2 else 'other'
        counts[kind] += 1
    return counts


class SNICacheEviction(SNIPSKResume):
    """Verify sessiond requests for a secondary service's cached sessions."""

    def __init__(self, cfg, logger, number, primary_sessiond,
                 primary_resume=True, client_resume=False, primary_host=False):
        super().__init__(cfg, logger)
        self.primary_sessiond = primary_sessiond
        self.primary_resume = primary_resume
        self.primary_host = primary_host
        if primary_host:
            self.hostname = 'primary.example'
            self.primary_keys = 'psk1.txt'
        if primary_resume:
            service = 'primary' if primary_host else 'secondary'
            self.params.description = f'{number}. SNI {service} sessiond eviction'
            self.verified = SESSIOND_VERIFIED
        else:
            self.params.description = (
                f'{number}. SNI primary sessionResume disabled sessiond lookup')
            self.verified = DISABLED_SESSIOND_VERIFIED
            self.events.failure += [
                'TLS accepted: previous session reused',
                'TLS connected: previous session reused'
            ]
        self.primary_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.secondary_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            for sock in (self.primary_sock, self.secondary_sock):
                sock.bind(('127.0.0.1', 0))
            self.primary_port = self.primary_sock.getsockname()[1]
            self.secondary_port = self.secondary_sock.getsockname()[1]
        except OSError:
            self.close_sessiond_sockets()
            raise
        self.server_options = (
            'sslVersion = TLSv1.2\noptions = NO_TICKET\nsessionCacheSize = 1')
        self.secondary_options = f'sessiond = 127.0.0.1:{self.secondary_port}'
        self.client_options = 'sslVersion = TLSv1.2'
        if not client_resume:
            self.client_options += '\nsessionResume = no'
        self.events.success = [self.verified]
        self.events.count = 1

    def close_sessiond_sockets(self):
        """Release the test's UDP sessiond endpoints."""
        self.primary_sock.close()
        self.secondary_sock.close()

    def primary_endpoint(self, cfg: Config, port: int) -> str:
        if self.primary_host:
            endpoint = f'connect = 127.0.0.1:{port}'
        else:
            endpoint = super().primary_endpoint(cfg, port)
        if not self.primary_resume:
            endpoint += '\nsessionResume = no'
        if self.primary_sessiond:
            endpoint += f'\nsessiond = 127.0.0.1:{self.primary_port}'
        return endpoint

    async def cleanup_stunnels(self):
        await super().cleanup_stunnels()
        if hasattr(self, 'counts'):
            return
        try:
            self.counts = {
                'primary': sessiond_counts(self.primary_sock),
                'secondary': sessiond_counts(self.secondary_sock),
            }
        finally:
            self.close_sessiond_sockets()
        empty = {'new': 0, 'get': 0, 'remove': 0, 'other': 0}
        expected = {'primary': empty, 'secondary': empty}
        if self.primary_resume and (not self.primary_host or self.primary_sessiond):
            endpoint = 'primary' if self.primary_host else 'secondary'
            expected[endpoint] = dict(
                empty, new=self.params.conn_num, remove=self.params.conn_num)
        primary_endpoint = (f'127.0.0.1:{self.primary_port}'
            if self.primary_sessiond else 'none')
        summary = (
            f'{self.params.description}: primary sessionResume:'
            f' {self.primary_resume}, primary sessiond: {primary_endpoint},'
            f' secondary sessiond: 127.0.0.1:{self.secondary_port},'
            f' expected: {expected}, actual: {self.counts}')
        if self.counts != expected:
            await self.cfg.mainq.put(LogEvent(
                etype='fatal_event', level=50,
                log=f'[sessiond-test] Something went wrong: {summary}'))
            return
        await self.cfg.mainq.put(LogEvent(
            etype='output_event', level=30,
            log=f'[sessiond-test] {self.verified}: {summary}'))


def load_libssl(cfg):
    """Load a libssl with the legacy client method symbols."""
    if sys.platform == 'darwin':
        # Loading Apple's unversioned system libssl can terminate Python.
        # Prefer the OpenSSL installation passed to maketest.py via --libs.
        for directory in cfg.utf8_env['LD_LIBRARY_PATH'].split(os.pathsep):
            library = pathlib.Path(directory) / 'libssl.dylib'
            if library.is_absolute() and library.is_file():
                return ctypes.CDLL(str(library))
        candidates = ['libssl.3.dylib', 'libssl.1.1.dylib']
    else:
        candidates = [None]
        found = ctypes.util.find_library('ssl')
        if found:
            candidates.append(found)
        candidates.extend([
            'libssl.so.3',
            'libssl.so.1.1',
            'libssl.so.1.0.0',
            'libssl.so',
            'libssl-3-x64.dll',
            'libssl-1_1-x64.dll',
        ])
    for name in candidates:
        try:
            lib = ctypes.CDLL(name)
        except OSError:
            continue
        if not hasattr(lib, 'SSL_new'):
            continue
        if hasattr(lib, 'TLS_client_method') or hasattr(lib, 'SSLv23_client_method'):
            return lib
    raise OSError('Unable to load libssl for TLS 1.2 renegotiation test')


class TLS12RenegClient:
    """Minimal blocking TLS 1.2 client that can omit SNI on renegotiation."""

    SSL_CTRL_SET_TLSEXT_HOSTNAME = 55
    SSL_ERROR_WANT_READ = 2
    SSL_ERROR_WANT_WRITE = 3
    SSL_ERROR_ZERO_RETURN = 6

    def __init__(self, port, hostname, lib):
        self.port = port
        self.hostname = hostname
        self.lib = lib
        self.sock = None
        self.ctx = None
        self.ssl = None
        self._configure_library()

    def _configure_library(self):
        lib = self.lib
        c_void_p = ctypes.c_void_p

        if hasattr(lib, 'TLS_client_method'):
            lib.TLS_client_method.restype = c_void_p
        else:
            lib.SSLv23_client_method.restype = c_void_p
        lib.SSL_CTX_new.argtypes = [c_void_p]
        lib.SSL_CTX_new.restype = c_void_p
        lib.SSL_CTX_free.argtypes = [c_void_p]
        lib.SSL_new.argtypes = [c_void_p]
        lib.SSL_new.restype = c_void_p
        lib.SSL_free.argtypes = [c_void_p]
        lib.SSL_set_fd.argtypes = [c_void_p, ctypes.c_int]
        lib.SSL_set_fd.restype = ctypes.c_int
        lib.SSL_ctrl.argtypes = [
            c_void_p, ctypes.c_int, ctypes.c_long, c_void_p]
        lib.SSL_ctrl.restype = ctypes.c_long
        lib.SSL_connect.argtypes = [c_void_p]
        lib.SSL_connect.restype = ctypes.c_int
        lib.SSL_write.argtypes = [c_void_p, c_void_p, ctypes.c_int]
        lib.SSL_write.restype = ctypes.c_int
        lib.SSL_read.argtypes = [c_void_p, c_void_p, ctypes.c_int]
        lib.SSL_read.restype = ctypes.c_int
        lib.SSL_renegotiate.argtypes = [c_void_p]
        lib.SSL_renegotiate.restype = ctypes.c_int
        lib.SSL_get_error.argtypes = [c_void_p, ctypes.c_int]
        lib.SSL_get_error.restype = ctypes.c_int
        lib.SSL_get_version.argtypes = [c_void_p]
        lib.SSL_get_version.restype = ctypes.c_char_p
        lib.ERR_get_error.restype = ctypes.c_ulong
        lib.ERR_error_string_n.argtypes = [
            ctypes.c_ulong, ctypes.c_char_p, ctypes.c_size_t]

    def _errors(self):
        messages = []
        while True:
            code = self.lib.ERR_get_error()
            if not code:
                break
            buf = ctypes.create_string_buffer(256)
            self.lib.ERR_error_string_n(code, buf, len(buf))
            messages.append(buf.value.decode('UTF-8', 'replace'))
        return '; '.join(messages) if messages else 'no OpenSSL error'

    def _ssl_call(self, func, *args):
        while True:
            result = func(self.ssl, *args)
            if result > 0:
                return result
            error = self.lib.SSL_get_error(self.ssl, result)
            if error == self.SSL_ERROR_ZERO_RETURN:
                return 0
            if error == self.SSL_ERROR_WANT_READ:
                ready = select.select([self.sock], [], [], 5)[0]
            elif error == self.SSL_ERROR_WANT_WRITE:
                ready = select.select([], [self.sock], [], 5)[1]
            else:
                raise RuntimeError(
                    f'TLS operation failed (SSL_get_error={error}):'
                    f' {self._errors()}')
            if not ready:
                raise RuntimeError(
                    f'TLS operation timed out: {self._errors()}')

    def connect(self):
        lib = self.lib
        if hasattr(lib, 'SSL_library_init'):
            lib.SSL_library_init()
        if hasattr(lib, 'TLS_client_method'):
            method = lib.TLS_client_method()
        else:
            method = lib.SSLv23_client_method()
        self.ctx = lib.SSL_CTX_new(method)
        if not self.ctx:
            raise RuntimeError(f'SSL_CTX_new failed: {self._errors()}')
        self.ssl = lib.SSL_new(self.ctx)
        if not self.ssl:
            raise RuntimeError(f'SSL_new failed: {self._errors()}')
        self.sock = socket.create_connection(
            ('127.0.0.1', self.port), timeout=5)
        if lib.SSL_set_fd(self.ssl, self.sock.fileno()) != 1:
            raise RuntimeError(f'SSL_set_fd failed: {self._errors()}')
        name = self.hostname.encode('UTF-8')
        if lib.SSL_ctrl(
                self.ssl, self.SSL_CTRL_SET_TLSEXT_HOSTNAME, 0,
                ctypes.c_char_p(name)) != 1:
            raise RuntimeError(f'Setting SNI failed: {self._errors()}')
        self._ssl_call(lib.SSL_connect)

    def clear_sni(self):
        if self.lib.SSL_ctrl(
                self.ssl, self.SSL_CTRL_SET_TLSEXT_HOSTNAME, 0, None) != 1:
            raise RuntimeError(f'Clearing SNI failed: {self._errors()}')

    def renegotiate(self):
        if self.lib.SSL_renegotiate(self.ssl) != 1:
            raise RuntimeError(f'SSL_renegotiate failed: {self._errors()}')

    def write(self, data):
        buf = ctypes.create_string_buffer(data)
        written = self._ssl_call(self.lib.SSL_write, buf, len(data))
        if written != len(data):
            raise RuntimeError(
                f'Short TLS write: {written} of {len(data)} bytes')

    def read_exact(self, size):
        data = b''
        while len(data) < size:
            buf = ctypes.create_string_buffer(size - len(data))
            count = self._ssl_call(self.lib.SSL_read, buf, size - len(data))
            if count <= 0:
                break
            data += buf.raw[:count]
        return data

    def version(self):
        value = self.lib.SSL_get_version(self.ssl)
        return value.decode('UTF-8') if value else ''

    def close(self):
        if self.ssl and self.lib:
            self.lib.SSL_free(self.ssl)
            self.ssl = None
        if self.ctx and self.lib:
            self.lib.SSL_CTX_free(self.ctx)
            self.ctx = None
        if self.sock:
            self.sock.close()
            self.sock = None


class SNIRenegotiation(StunnelAcceptConnect):
    """Renegotiate TLS 1.2 without repeating SNI on a virtual service."""

    def __init__(self, cfg: Config, logger: logging.Logger, number: int):
        super().__init__(cfg, logger)
        self.params.services = ['server_virtual']
        self.params.conn_num = 2
        self.params.description = (
            f'{number}. TLS 1.2 renegotiation without repeated SNI')
        self.events.skip = [
            'Incorrect version of TLS protocol',
            'Invalid protocol version'
        ]
        self.events.success = [RENEGOTIATION_VERIFIED]
        self.events.failure = ['Something went wrong']
        self.events.count = 1

    async def prepare_server_cfgfile(
        self, cfg: Config, port: int, service: str
    ) -> pathlib.Path:
        reneg_option = ''
        if cfg.versions.get('stunnel-openssl', (0, 0, 0)) >= (3, 0, 0):
            reneg_option = 'options = ALLOW_CLIENT_RENEGOTIATION\n'
        contents = f"""
    foreground = yes
    debug = debug
    syslog = no
    sslVersion = TLSv1.2
    renegotiation = yes
    {reneg_option}
    [{service}]
    accept = 127.0.0.1:0
    cert = {cfg.certdir}/server_cert.pem
    exec = {cfg.pythondir}
    execArgs = python3 {cfg.scriptdir}/error.py

    [sni]
    sni = {service}:*.mydomain.com
    cert = {cfg.certdir}/server_cert.pem
    connect = 127.0.0.1:{port}
    """
        cfgfile = cfg.tempd / "stunnel_server.conf"
        cfgfile.write_text(contents, encoding="UTF-8")
        return cfgfile

    async def client_connected_cb(self, server_reader, server_writer):
        try:
            while True:
                try:
                    line = await server_reader.readline()
                except OSError:
                    break
                if not line:
                    break
                await self.cfg.mainq.put(LogEvent(
                    etype='log', level=20,
                    log=f'[sni-reneg] backend received {line!r}'))
                if not line.startswith(b'Hello '):
                    await self.cfg.mainq.put(LogEvent(
                        etype='fatal_event', level=50,
                        log=f'Something went wrong: backend received {line!r}'))
                    break
                try:
                    server_writer.write(b'There!\n')
                    await server_writer.drain()
                except OSError:
                    break
        finally:
            server_writer.close()
            try:
                await server_writer.wait_closed()
            except OSError:
                pass

    def run_scenario(self, port):
        client = TLS12RenegClient(port, SECONDARY_NAME, load_libssl(self.cfg))
        records = []
        try:
            client.connect()
            version = client.version()
            if version != 'TLSv1.2':
                raise RuntimeError(
                    f'Initial SNI connection negotiated {version!r},'
                    f' expected TLSv1.2')
            client.write(b'Hello 0\n')
            response = client.read_exact(7)
            if response != b'There!\n':
                raise RuntimeError(
                    f'Initial SNI connection received {response!r}')
            records.append({
                'phase': 'initial handshake',
                'hostname': SECONDARY_NAME,
                'version': version,
                'response': response.decode('UTF-8').strip(),
            })

            client.clear_sni()
            client.renegotiate()
            client.write(b'Hello 1\n')
            response = client.read_exact(7)
            if response != b'There!\n':
                raise RuntimeError(
                    f'Renegotiation without SNI received {response!r}')
            version = client.version()
            if version != 'TLSv1.2':
                raise RuntimeError(
                    f'Renegotiation negotiated {version!r}, expected TLSv1.2')
            records.append({
                'phase': 'renegotiation without SNI',
                'hostname': SECONDARY_NAME,
                'version': version,
                'response': response.decode('UTF-8').strip(),
            })
            return records
        finally:
            client.close()

    async def start_connections(self, cfgfile, port):
        await run_connections(
            self, port, 'renegotiation omits SNI', self.run_scenario, port)
        await self.cfg.mainq.put(LogEvent(
            etype='output_event', level=30,
            log=f'[sni-reneg] {RENEGOTIATION_VERIFIED}'))


class SNITicketKeyResume(StunnelAcceptConnect):
    """Verify custom ticket key fallback and secondary overrides."""

    TICKET_KEYS = {
        'A': (':'.join(['11'] * 32), ':'.join(['12'] * 32)),
        'B': (':'.join(['21'] * 32), ':'.join(['22'] * 32)),
        'C': (':'.join(['31'] * 32), ':'.join(['32'] * 32)),
        'D': (':'.join(['41'] * 32), ':'.join(['42'] * 32)),
    }

    def __init__(self, cfg: Config, logger: logging.Logger, number: int):
        super().__init__(cfg, logger)
        self.server_configs = {
            'ticket_server_fallback': ('A', None),
            'ticket_server_source': ('A', 'B'),
            'ticket_server_positive': ('D', 'B'),
            'ticket_server_negative': ('A', 'C'),
        }
        self.ports = {}
        self.params.services = list(self.server_configs)
        self.params.conn_num = 6
        self.params.description = (
            f'{number}. SNI custom ticket-key fallback and override')
        self.events.skip = [
            'Incorrect version of TLS protocol',
            'Invalid protocol version'
        ]
        self.events.success = [TICKET_KEY_VERIFIED]
        self.events.failure = ['Something went wrong']
        self.events.count = 1

    @classmethod
    def key_lines(cls, name):
        if name is None:
            return ''
        key, mac = cls.TICKET_KEYS[name]
        return (
            f'    ticketKeySecret = {key}\n'
            f'    ticketMacSecret = {mac}\n')

    async def prepare_server_cfgfile(
        self, cfg: Config, port: int, service: str
    ) -> pathlib.Path:
        primary_key, secondary_key = self.server_configs[service]
        contents = f"""
    foreground = yes
    debug = debug
    syslog = no
    sslVersion = TLSv1.2
    options = -NO_TICKET

    [ticket_primary]
    accept = 127.0.0.1:0
    cert = {cfg.certdir}/server_cert.pem
{self.key_lines(primary_key)}    connect = 127.0.0.1:{port}

    [ticket_secondary]
    sni = ticket_primary:*.mydomain.com
    cert = {cfg.certdir}/server_cert.pem
{self.key_lines(secondary_key)}    connect = 127.0.0.1:{port}
    """
        cfgfile = cfg.tempd / f"stunnel_{service}.conf"
        cfgfile.write_text(contents, encoding="UTF-8")
        return cfgfile

    async def start_stunnel(self, cfgfile, service):
        port = await super().start_stunnel(cfgfile, service)
        self.ports[service] = int(port)
        return port

    @staticmethod
    def assert_new_session(info, phase):
        if info['version'] != 'TLSv1.2':
            raise RuntimeError(
                f'{phase}: negotiated {info["version"]!r}, expected TLSv1.2')
        if info['reused']:
            raise RuntimeError(f'{phase}: unexpectedly resumed a session')
        if not info['has_ticket']:
            raise RuntimeError(f'{phase}: did not receive a ticket')

    @staticmethod
    def assert_resumed(info, phase):
        if info['version'] != 'TLSv1.2':
            raise RuntimeError(
                f'{phase}: negotiated {info["version"]!r}, expected TLSv1.2')
        if not info['reused']:
            raise RuntimeError(f'{phase}: ticket resumption failed')

    def run_scenario(self):
        ctx = client_context(ssl.TLSVersion.TLSv1_2)
        records = []
        idx = 0

        fallback = self.ports['ticket_server_fallback']
        first = SNICrossResume.exchange(
            ctx, fallback, SECONDARY_NAME, None, idx)
        idx += 1
        self.assert_new_session(first, 'primary fallback full handshake')
        same = SNICrossResume.exchange(
            ctx, fallback, SECONDARY_NAME, first['session'], idx)
        idx += 1
        self.assert_resumed(same, 'primary fallback same-name resume')
        records.append({
            'phase': 'primary-only fallback',
            'hostname': SECONDARY_NAME,
            'reused': same['reused'],
            'version': same['version'],
        })

        source = self.ports['ticket_server_source']
        source_first = SNICrossResume.exchange(
            ctx, source, SECONDARY_NAME, None, idx)
        idx += 1
        self.assert_new_session(source_first, 'secondary override source')
        positive = self.ports['ticket_server_positive']
        positive_info = SNICrossResume.exchange(
            ctx, positive, SECONDARY_NAME, source_first['session'], idx)
        idx += 1
        self.assert_resumed(
            positive_info, 'secondary override across fresh primary')
        records.append({
            'phase': 'secondary override matches',
            'hostname': SECONDARY_NAME,
            'reused': positive_info['reused'],
            'version': positive_info['version'],
        })

        source_second = SNICrossResume.exchange(
            ctx, source, SECONDARY_NAME, None, idx)
        idx += 1
        self.assert_new_session(source_second, 'secondary override negative')
        negative = self.ports['ticket_server_negative']
        negative_info = SNICrossResume.exchange(
            ctx, negative, SECONDARY_NAME, source_second['session'], idx)
        if negative_info['version'] != 'TLSv1.2':
            raise RuntimeError(
                f'Secondary override mismatch negotiated'
                f' {negative_info["version"]!r}, expected TLSv1.2')
        if negative_info['reused']:
            raise RuntimeError(
                'Ticket encrypted with the secondary key resumed after'
                ' changing the secondary key')
        records.append({
            'phase': 'secondary override mismatch',
            'hostname': SECONDARY_NAME,
            'reused': negative_info['reused'],
            'version': negative_info['version'],
        })
        return records

    async def start_connections(self, cfgfile, port):
        await run_connections(
            self, port, f'servers {self.ports!r}', self.run_scenario)
        await self.cfg.mainq.put(LogEvent(
            etype='output_event', level=30,
            log=f'[ticket-key] {TICKET_KEY_VERIFIED}'))


class SNICipherSuitesResume(SNIClientAuthResume):
    """Verify TLS 1.3 uses the selected service's ciphersuites list."""

    def __init__(self, cfg: Config, logger: logging.Logger, number: int):
        super().__init__(
            cfg, logger, number,
            'TLS 1.3 ciphersuites across SNI services',
            ['ciphersuites = TLS_AES_256_GCM_SHA384'],
            ['ciphersuites = TLS_AES_128_GCM_SHA256'])
        self.params.conn_num = 2
        self.verified = TLS_POLICY_VERIFIED
        self.output_tag = 'sni-policy'
        self.events.success = [self.verified]

    def run_scenario(self, port):
        ctx = client_context(ssl.TLSVersion.TLSv1_3)
        records = []
        for idx, (hostname, expected) in enumerate((
                ('primary.example', 'TLS_AES_256_GCM_SHA384'),
                (SECONDARY_NAME, 'TLS_AES_128_GCM_SHA256'))):
            info = SNICrossResume.exchange(
                ctx, port, hostname, None, idx)
            if info['version'] != 'TLSv1.3':
                raise RuntimeError(
                    f'SNI {hostname!r} negotiated {info["version"]!r},'
                    f' expected TLSv1.3')
            if info['cipher'] != expected:
                raise RuntimeError(
                    f'SNI {hostname!r} selected cipher {info["cipher"]!r},'
                    f' expected {expected!r}')
            records.append({
                'hostname': hostname,
                'cipher': info['cipher'],
                'version': info['version'],
            })
        return records


class SNISecurityLevelResume(SNIClientAuthResume):
    """Verify secondary securityLevel applies under early SNI routing."""

    def __init__(self, cfg: Config, logger: logging.Logger, number: int):
        super().__init__(
            cfg, logger, number,
            'TLS securityLevel across SNI services',
            [
                'securityLevel = 1',
                'ciphersuites = TLS_AES_128_GCM_SHA256',
            ],
            [
                'securityLevel = 4',
                'ciphersuites = TLS_AES_128_GCM_SHA256',
            ])
        self.server_certfile = cfg.tempd / 'security_level.pem'
        self.params.conn_num = 2
        self.verified = TLS_POLICY_VERIFIED
        self.output_tag = 'sni-policy'
        self.events.success = [self.verified]

    async def ensure_certificate(self):
        if self.server_certfile.exists():
            return
        keyfile = self.server_certfile.with_suffix('.key')
        commands = (
            [
                'openssl', 'ecparam', '-name', 'secp384r1',
                '-genkey', '-noout', '-out', str(keyfile),
            ],
            [
                'openssl', 'req', '-new', '-x509',
                '-key', str(keyfile),
                '-out', str(self.server_certfile),
                '-days', '1', '-subj', '/CN=localhost',
            ],
        )
        for command in commands:
            await self.cfg.mainq.put(LogEvent(
                etype='log', level=20,
                log=f'[sni-policy] Launching {command!r}'))
            try:
                proc = await asyncio.create_subprocess_exec(
                    *command, stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.PIPE)
            except OSError as err:
                raise OutputError(f'Cannot run {command!r}: {err}') from err
            try:
                await self.cfg.mainq.put(LogEvent(
                    etype='log', level=20,
                    log=f'[sni-policy] Started helper PID {proc.pid}'))
                _, stderr = await asyncio.wait_for(
                    proc.communicate(), timeout=PROCESS_TIMEOUT)
            except asyncio.TimeoutError as err:
                raise OutputError(
                    f'{command!r} (PID {proc.pid}) timed out after'
                    f' {PROCESS_TIMEOUT} seconds') from err
            finally:
                if proc.returncode is None:
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass
                    try:
                        await asyncio.wait_for(proc.communicate(), timeout=PROCESS_TIMEOUT)
                    except asyncio.TimeoutError as err:
                        raise OutputError(
                            f'Failed to reap {command!r} (PID {proc.pid})') from err
            result = (f'Helper PID {proc.pid} exited with code {proc.returncode}:'
                      f' {stderr.decode("UTF-8", "replace")!r}')
            if proc.returncode:
                raise OutputError(f'{command!r}: {result}')
            await self.cfg.mainq.put(LogEvent(
                etype='log', level=20, log=f'[sni-policy] {result}'))
        with self.server_certfile.open('a', encoding='UTF-8') as file:
            file.write(keyfile.read_text(encoding='UTF-8'))
        keyfile.unlink()

    async def prepare_server_cfgfile(
        self, cfg: Config, port: int, service: str
    ) -> pathlib.Path:
        await self.ensure_certificate()
        return await super().prepare_server_cfgfile(cfg, port, service)

    def run_scenario(self, port):
        ctx = client_context(ssl.TLSVersion.TLSv1_3)
        expected_cipher = 'TLS_AES_128_GCM_SHA256'
        primary = SNICrossResume.exchange(
            ctx, port, 'primary.example', None, 0)
        if primary['version'] != 'TLSv1.3':
            raise RuntimeError(
                f'Primary service negotiated {primary["version"]!r},'
                f' expected TLSv1.3')
        if primary['cipher'] != expected_cipher:
            raise RuntimeError(
                f'Primary service selected {primary["cipher"]!r},'
                f' expected {expected_cipher!r}')
        rejected = self.connect_rejected(
            ctx, port, SECONDARY_NAME, None,
            'secondary securityLevel policy check', 'SSLV3_ALERT_HANDSHAKE_FAILURE')
        return [
            {
                'hostname': 'primary.example',
                'version': primary['version'],
                'cipher': primary['cipher'],
            },
            rejected,
        ]


class StunnelClientServerTest(Plugin):
    """Stunnel client-server tests
       HTTP client --> stunnel client --> stunnel server --> HTTP server
    """
    # pylint: disable=too-few-public-methods

    def __init__(self):
        super().__init__()
        self.description = 'SNI virtual service with static PSK session resumption'


    async def perform_operation(self, cfg: Config, logger: logging.Logger) -> None:
        """Run tests"""
        stunnel = SNIPSKResume(cfg, logger)
        await stunnel.test_stunnel(cfg)
        if 'EARLY_SNI' in cfg.tls_features:
            # Only SECONDARY_NAME selects the virtual service.
            contexts = {}
            number = 342
            for tickets in (False, True):
                for hostname in ('primary.example', 'alias.example', '',
                                 SECONDARY_NAME):
                    test = SNIContextResume(cfg, logger, number, hostname, tickets, contexts)
                    await test.test_stunnel(cfg)
                    number += 1

            for primary_sessiond in (False, True):
                test = SNICacheEviction(cfg, logger, number, primary_sessiond)
                await test.test_stunnel(cfg)
                number += 1

            for tickets in (False, True):
                test = SNICrossResume(cfg, logger, number, tickets)
                await test.test_stunnel(cfg)
                number += 1

            test = SNINoResume(cfg, logger, number)
            await test.test_stunnel(cfg)
            number += 1

            test = SNICacheEviction(cfg, logger, number, True,
                primary_resume=False, client_resume=True)
            await test.test_stunnel(cfg)
            number += 1

            test = SNICrossResume(cfg, logger, number, True, tls13=True)
            await test.test_stunnel(cfg)
            number += 1

            test = SNITLS13NoResume(cfg, logger, number)
            await test.test_stunnel(cfg)
            number += 1

            test = SNIRequireCertResume(cfg, logger, number)
            await test.test_stunnel(cfg)
            number += 1

            test = SNICrlResume(cfg, logger, number)
            await test.test_stunnel(cfg)
            number += 1

            test = SNICacheEviction(cfg, logger, number, True, primary_host=True)
            await test.test_stunnel(cfg)
            number += 1

            test = SNIRenegotiation(cfg, logger, number)
            await test.test_stunnel(cfg)
            number += 1

            test = SNITicketKeyResume(cfg, logger, number)
            await test.test_stunnel(cfg)
            number += 1

            test = SNICipherSuitesResume(cfg, logger, number)
            await test.test_stunnel(cfg)
            number += 1

            test = SNISecurityLevelResume(cfg, logger, number)
            await test.test_stunnel(cfg)
            number += 1

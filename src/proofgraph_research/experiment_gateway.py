"""Runner-owned Responses admission gateway; never forwards worker credentials.

Only text/function-tool requests to the frozen model are admitted. Reservations
survive disconnects, upstream failures and coordinator loss. Cost uses frozen
upper-bound rates, charging cached input at the full input rate.
"""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
import json
import os
import socket
import threading
import time
from urllib.parse import urlsplit
import uuid

from proofgraph.canonical import canonical_json_bytes
from .experiment_spec import ExperimentError, exact, integer

COUNT_FIELDS = frozenset('model input instructions tools tool_choice parallel_tool_calls reasoning text truncation'.split())
REQUEST_FIELDS = COUNT_FIELDS | {'stream', 'max_output_tokens', 'store', 'include', 'metadata', 'prompt_cache_key', 'service_tier'}


def validate_gateway(config):
    exact(config, 'endpoint api_key_env max_input_tokens max_output_tokens input_microusd_per_million output_microusd_per_million', 'model gateway')
    endpoint = urlsplit(config['endpoint'])
    if endpoint.scheme != 'https' or not endpoint.hostname or endpoint.username or endpoint.password or endpoint.query or endpoint.fragment:
        raise ExperimentError('gateway requires an HTTPS provider endpoint without credentials or query')
    if type(config['api_key_env']) is not str or not config['api_key_env'].isidentifier():
        raise ExperimentError('gateway credential must name an environment variable')
    for key in ('max_input_tokens', 'max_output_tokens', 'input_microusd_per_million', 'output_microusd_per_million'):
        integer(config[key], 1, 10**9, key)
    return config


def cost_bound(config, inputs, outputs):
    return (inputs * config['input_microusd_per_million'] + outputs * config['output_microusd_per_million'] + 999_999) // 1_000_000


def prepare_request(value, model, config):
    if type(value) is not dict or set(value) - REQUEST_FIELDS or value.get('model') != model:
        raise ExperimentError('unsupported request fields or model')
    if any(type(tool) is not dict or tool.get('type') not in {'function', 'custom'} for tool in value.get('tools', [])):
        raise ExperimentError('hosted tools have unbounded additional charges')
    def text_only(item):
        if isinstance(item, dict):
            if item.get('type') not in {None, 'message', 'input_text', 'output_text', 'refusal',
                    'function_call', 'function_call_output', 'custom_tool_call', 'custom_tool_call_output',
                    'reasoning', 'reasoning_text', 'summary_text', 'compaction'} or 'file_id' in item:
                raise ExperimentError('gateway requires self-contained text inputs')
            for child in item.values():
                text_only(child)
        elif isinstance(item, list):
            for child in item:
                text_only(child)
    text_only(value.get('input'))
    if 'stream' in value and type(value['stream']) is not bool:
        raise ExperimentError('stream must be boolean')
    output = value.get('max_output_tokens', config['max_output_tokens'])
    integer(output, 1, config['max_output_tokens'], 'request output ceiling')
    return {**value, 'max_output_tokens': output, 'store': False, 'service_tier': 'default', 'truncation': 'disabled'}


class ResponsesTransport:
    """No proxy environment, redirects, credential forwarding or hidden retries."""
    def __init__(self, endpoint, key):
        self.endpoint, self.key = urlsplit(endpoint), key
        self.active, self.lock = set(), threading.Lock()
        self.closed = False

    @contextmanager
    def post(self, suffix, value, timeout):
        connection = http.client.HTTPSConnection(self.endpoint.hostname, self.endpoint.port, timeout=timeout)
        with self.lock:
            if self.closed:
                raise ExperimentError('provider transport closed')
            self.active.add(connection)
        try:
            connection.request('POST', self.endpoint.path.rstrip('/') + suffix,
                canonical_json_bytes(value), {'Authorization': 'Bearer ' + self.key, 'Content-Type': 'application/json'})
            response = connection.getresponse()
            if response.status != 200:
                raise ExperimentError('provider rejected request; reservation retained')
            yield response
        finally:
            with self.lock:
                self.active.discard(connection)
            connection.close()

    def close(self):
        with self.lock:
            self.closed = True
            connections = list(self.active)
        for connection in connections:
            if connection.sock is not None:
                try:
                    connection.sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass  # The handler may already have closed this connection.
            connection.close()


class ModelGateway:
    def __init__(self, ledger, config, model, duration_ms, *, transport=None):
        validate_gateway(config)
        self.ledger, self.config, self.model = ledger, config, model
        self.deadline = time.monotonic() + duration_ms / 1000
        self.transport = transport if transport is not None else ResponsesTransport(config['endpoint'], os.environ[config['api_key_env']])
        self.path = '/v1/' + uuid.uuid4().hex
        self.stopped = threading.Event()
        self.settlement_lock = threading.Lock()
        self.server = None

    def timeout(self):
        remaining = self.deadline - time.monotonic()
        if self.stopped.is_set() or remaining <= 0:
            raise ExperimentError('gateway trial deadline expired')
        return min(60, remaining)

    def invoke(self, value, emit):
        self.timeout()
        body = prepare_request(value, self.model, self.config)
        call_id = 'call-' + uuid.uuid4().hex
        upper = {'input_tokens': self.config['max_input_tokens'], 'output_tokens': body['max_output_tokens'],
                 'cost_microusd': cost_bound(self.config, self.config['max_input_tokens'], body['max_output_tokens']), 'model_requests': 1}
        self.ledger.reserve(call_id, 'native', upper)
        # Reserve before even asking the counter. A lost/failed preflight stays
        # charged conservatively, preventing free retry loops.
        with self.transport.post('/responses/input_tokens', {key: body[key] for key in COUNT_FIELDS if key in body}, self.timeout()) as response:
            counted = response.read(1024 * 1024 + 1)
        if len(counted) > 1024 * 1024:
            raise ExperimentError('oversized token count')
        integer(json.loads(counted)['input_tokens'], 0, upper['input_tokens'], 'provider input count')
        terminal = None
        with self.transport.post('/responses', body, self.timeout()) as response:
            streaming = bool(body.get('stream', False))
            emit(None, streaming)
            if streaming:
                total, pending = 0, []
                while True:
                    self.timeout()
                    line = response.readline(1024 * 1024 + 1)
                    if not line:
                        break
                    total += len(line)
                    if len(line) > 1024 * 1024 or total > 64 * 1024 * 1024:
                        raise ExperimentError('provider stream limit exceeded')
                    emit(line, streaming)
                    if line.startswith(b'data:'):
                        pending.append(line[5:].strip())
                    if line.strip() == b'' and pending:
                        payload = b'\n'.join(pending)
                        pending.clear()
                        if payload == b'[DONE]':
                            continue
                        event = json.loads(payload)
                        if event.get('type') in {'response.completed', 'response.incomplete'}:
                            if terminal is not None:
                                raise ExperimentError('duplicate terminal event')
                            terminal = event['response']
            else:
                payload = response.read(64 * 1024 * 1024 + 1)
                if len(payload) > 64 * 1024 * 1024:
                    raise ExperimentError('provider response limit exceeded')
                terminal = json.loads(payload)
                emit(payload, streaming)
        if terminal is None or terminal.get('status') not in {'completed', 'incomplete'}:
            raise ExperimentError('missing final usage; reservation retained')
        usage = terminal['usage']
        inputs, outputs = usage['input_tokens'], usage['output_tokens']
        integer(inputs, 0, 2**53-1, 'input usage')
        integer(outputs, 0, 2**53-1, 'output usage')
        with self.settlement_lock:
            if not self.stopped.is_set():
                self.ledger.settle(call_id, {'input_tokens': inputs, 'output_tokens': outputs,
                    'cost_microusd': cost_bound(self.config, inputs, outputs), 'model_requests': 1})

    def __enter__(self):
        gateway = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass  # Request URLs and content never enter a log.

            def do_POST(self):
                sent = False
                def emit(payload, streaming):
                    nonlocal sent
                    if payload is None:
                        self.send_response(200)
                        self.send_header('Content-Type', 'text/event-stream' if streaming else 'application/json')
                        self.end_headers()
                        sent = True
                    else:
                        self.wfile.write(payload)
                        self.wfile.flush()
                try:
                    self.connection.settimeout(gateway.timeout())
                    if self.path != gateway.path + '/responses' or self.headers.get('Transfer-Encoding'):
                        raise ExperimentError('unsupported gateway route')
                    length = int(self.headers.get('Content-Length', '0'))
                    integer(length, 1, 16 * 1024 * 1024, 'request bytes')
                    payload = self.rfile.read(length)
                    if len(payload) != length:
                        raise ExperimentError('incomplete request')
                    gateway.invoke(json.loads(payload), emit)
                except (OSError, ValueError, TypeError, KeyError, http.client.HTTPException):
                    if not sent:
                        self.send_error(429, 'Model admission failed; no automatic retry')
                finally:
                    self.close_connection = True
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval':0.05}, daemon=True)
        self.thread.start()
        self.url = f'http://127.0.0.1:{self.server.server_port}{self.path}'
        return self

    def __exit__(self, *args):
        with self.settlement_lock:
            self.stopped.set()
        close_transport = getattr(self.transport, "close", None)
        if close_transport is not None:
            close_transport()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

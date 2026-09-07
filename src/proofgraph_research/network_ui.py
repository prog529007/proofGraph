"""Loopback-only existing research UI over a disposable shared-state session."""

import io
from http.server import ThreadingHTTPServer
import threading

from .distributed_http import DistributedHTTPError
from .network_http import _BoundedResponse
from .web_ui import ResearchWebUIRequestHandler, _HTTPError


class NetworkUIServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, port, runtime):
        self.runtime = runtime
        self._local = threading.local()
        super().__init__(("127.0.0.1", port), _NetworkUIHandler)

    @property
    def application(self):
        return self._local.application


class _NetworkUIHandler(ResearchWebUIRequestHandler):
    _buffering = False

    def _json_error(self, error, **kwargs):
        if self._buffering:
            raise error
        super()._json_error(error, **kwargs)

    def _transaction(self, operation):
        output, source = self.wfile, self.rfile
        try:
            self.connection.settimeout(5)
            if self.command == "POST":
                # Enrollment and immediate revocation remain on the dedicated
                # operator API. Generic UI join would bypass host binding.
                if self.path != "/api/v1/steering":
                    raise _HTTPError(405, "use_network_operator_api", "only steering POSTs are enabled on this UI")
                if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) != 1:
                    raise _HTTPError(400, "bad_request", "ambiguous request framing")
                length = int(self.headers.get("Content-Length"))
                if not 0 <= length <= 64 * 1024:
                    raise _HTTPError(413, "request_too_large", "steering request exceeds its bound")
                body = self.rfile.read(length)
                if len(body) != length:
                    raise _HTTPError(400, "bad_request", "truncated request")
                self.rfile = io.BytesIO(body)
            self.wfile = _BoundedResponse()
            self._buffering = True
            with self.server.runtime.session() as composition:
                self.server._local.application = composition.web_application()
                operation()
            response = self.wfile.getvalue()
            self._buffering = False
            self.wfile = output
            output.write(response)
        except _HTTPError as exc:
            self._fail(output, exc)
        except (OSError, TimeoutError):
            self.close_connection = True
        except Exception:
            self._fail(output, _HTTPError(503, "shared_coordinator_unavailable", "shared coordinator is unavailable"))
        finally:
            self._buffering = False
            self.wfile, self.rfile = output, source
            self.server._local.application = None
            self.close_connection = True

    def _fail(self, output, error):
        self._buffering = False
        self.wfile = output
        self._headers_buffer = []
        super()._json_error(error, head_only=self.command == "HEAD")

    def do_GET(self):
        self._transaction(super().do_GET)

    def do_HEAD(self):
        self._transaction(super().do_HEAD)

    def do_POST(self):
        self._transaction(super().do_POST)

    def _method_not_allowed(self):
        self._json_error(_HTTPError(405, "method_not_allowed", "method is not allowed"), head_only=False)

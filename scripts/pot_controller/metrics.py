from __future__ import annotations

import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from pot_controller.loop import Snapshot

log = logging.getLogger("pot_controller")

_GAUGES = [
    ("pot_controller_rate", "Pot rate the controller is currently seeding (bundles/s)."),
    ("pot_controller_drain_rate", "EWMA measured sig.ingest drain — bundles/s draining now."),
    ("pot_controller_capacity_est", "Peak-hold capacity = the operating point (bundles/s)."),
    ("pot_controller_queue_ready", "sig.ingest messages_ready (the setpoint variable)."),
    ("pot_controller_queue_unacked", "sig.ingest messages_unacked (worker-busy health)."),
    ("pot_controller_error", "1 while the last signal read failed (holding)."),
    ("pot_controller_degraded", "1 while holding / write-unavailable (self-heal pending)."),
    ("pot_controller_ceiling_pinned", "1 while pinned at the ceiling (can't raise emission)."),
]


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._snap: Snapshot | None = None

    def publish(self, snap: Snapshot) -> None:
        with self._lock:
            self._snap = snap

    def render(self) -> str:
        with self._lock:
            s = self._snap
        values = {
            "pot_controller_rate": s.rate if s else 0.0,
            "pot_controller_drain_rate": s.drain if s else 0.0,
            "pot_controller_capacity_est": s.capacity if s else 0.0,
            "pot_controller_queue_ready": s.ready if s else 0.0,
            "pot_controller_queue_unacked": s.unacked if s else 0.0,
            "pot_controller_error": 1 if (s and s.error) else 0,
            "pot_controller_degraded": 1 if (s and s.degraded) else 0,
            "pot_controller_ceiling_pinned": 1 if (s and s.ceiling_pinned) else 0,
        }
        lines: list[str] = []
        for name, help_text in _GAUGES:
            lines.append(f"# HELP {name} {help_text}")
            lines.append(f"# TYPE {name} gauge")
            lines.append(f"{name} {_fmt(values[name])}")
        regime = s.regime if s else "unknown"
        lines.append("# HELP pot_controller_regime The active control regime (1 for the current).")
        lines.append("# TYPE pot_controller_regime gauge")
        lines.append(f'pot_controller_regime{{regime="{regime}"}} 1')
        return "\n".join(lines) + "\n"


def _fmt(v) -> str:
    f = float(v)
    return str(int(f)) if f.is_integer() else repr(f)


def serve(metrics: Metrics, addr: str) -> ThreadingHTTPServer:
    host, _, port = addr.rpartition(":")
    if not host or not port:
        raise ValueError(f"metrics addr must be host:port, got {addr!r}")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path != "/metrics":
                self.send_error(404)
                return
            body = metrics.render().encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer((host, int(port)), Handler)
    threading.Thread(target=server.serve_forever, name="pot-metrics", daemon=True).start()
    log.info("pot-controller: /metrics serving on %s", addr)
    return server

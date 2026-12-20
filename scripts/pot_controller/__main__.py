from __future__ import annotations

import logging
import os
import signal
import sys
import time

from pot_controller.config import Config, ConfigError
from pot_controller.loop import Controller
from pot_controller.metrics import Metrics, serve
from pot_controller.signals import PrometheusClient
from pot_controller.writer import RateWriter, connect

log = logging.getLogger("pot_controller")


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    try:
        cfg = Config.from_env(dict(os.environ))
    except ConfigError as e:
        log.error("fatal config error: %s", e)
        return 2

    metrics = Metrics()
    serve(metrics, cfg.metrics_addr)

    client = PrometheusClient(cfg.prom_url, prom_range=cfg.prom_range, timeout=cfg.io_timeout)
    writer = RateWriter(connect(cfg.redis_url, timeout=cfg.io_timeout))
    ctl = Controller(cfg, client, writer, metrics, clock=time.monotonic, sleep=time.sleep)

    def _handle(signum, _frame):
        log.info("pot-controller: received signal %s, stopping", signum)
        ctl.stop()

    signal.signal(signal.SIGTERM, _handle)
    signal.signal(signal.SIGINT, _handle)

    b = cfg.bounds
    log.info(
        "pot-controller: ACTIVE (sole writer). prom=%s pot=%s T_ctrl=%.0fs start=%.0f "
        "floor=%.0f ceiling=%.0f q_target=%.0f q_highwater=%.0f kp=%s",
        cfg.prom_url,
        cfg.redis_url,
        cfg.t_ctrl,
        cfg.start_rate,
        b.rate_floor,
        b.rate_ceiling,
        b.q_target,
        b.q_highwater,
        b.kp,
    )
    ctl.run()
    log.info("pot-controller: stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())

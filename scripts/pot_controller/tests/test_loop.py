from pot_controller.config import Config
from pot_controller.control import Regime
from pot_controller.loop import Controller
from pot_controller.signals import RawSample, SignalsError
from pot_controller.writer import WriteUnavailable


def make_config(**over):
    env = {
        "BN_POT_CONTROLLER_PROM_URL": "http://prom:9090",
        "BN_POT_CONTROLLER_RATE_FLOOR": "2000",
        "BN_POT_CONTROLLER_RATE_CEILING": "8000",
        "BN_POT_CONTROLLER_Q_TARGET": "768",
        "BN_POT_CONTROLLER_Q_HIGHWATER": "20000",
        "BN_POT_CONTROLLER_START_RATE": "5000",
        "BN_POT_CONTROLLER_T_CTRL": "30",
        "BN_POT_CONTROLLER_TAU_DRAIN": "0.001",
        "BN_POT_CONTROLLER_TAU_READY": "0.001",
        "BN_POT_CONTROLLER_TAU_CAP_UP": "0.001",
        "BN_POT_CONTROLLER_TAU_CAP_DOWN": "0.001",
    }
    env.update({f"BN_POT_CONTROLLER_{k}": str(v) for k, v in over.items()})
    return Config.from_env(env)


class FakeSignals:
    def __init__(self, script):
        self._script = list(script)

    def sample(self):
        item = self._script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class FakeWriter:
    def __init__(self, fail_writes=()):
        self.writes = []
        self._fail = set(fail_writes)

    def write(self, rate, burst_seconds):
        if len(self.writes) in self._fail:
            self.writes.append(("FAILED", rate))
            raise WriteUnavailable("redis down")
        self.writes.append((rate, burst_seconds))


class FakeMetrics:
    def __init__(self):
        self.snapshots = []

    def publish(self, snap):
        self.snapshots.append(snap)


class Clock:
    def __init__(self):
        self.t = 0.0

    def now(self):
        return self.t

    def sleep(self, secs):
        self.t += secs


def build(script, cfg=None, fail_writes=()):
    cfg = cfg or make_config()
    clk = Clock()
    sig = FakeSignals(script)
    wr = FakeWriter(fail_writes=fail_writes)
    m = FakeMetrics()
    ctl = Controller(cfg, sig, wr, m, clock=clk.now, sleep=clk.sleep)
    return ctl, wr, m, clk


def test_at_target_writes_the_measured_drain_and_publishes():
    ctl, wr, m, _ = build([RawSample(ready=768.0, unacked=100.0, drain=4000.0)])
    ctl.tick()
    assert wr.writes[-1][0] == 4000.0
    snap = m.snapshots[-1]
    assert snap.rate == 4000.0
    assert snap.regime == Regime.HOLD.value
    assert snap.error is False
    assert snap.degraded is False


def test_signal_outage_holds_last_good_rate_and_keeps_writing():
    ctl, wr, m, _ = build([RawSample(768.0, 100.0, 4000.0), SignalsError("prom down")])
    ctl.tick()
    ctl.tick()
    assert wr.writes[-1] == (4000.0, 1.0)
    snap = m.snapshots[-1]
    assert snap.error is True
    assert snap.degraded is True
    assert snap.rate == 4000.0


def test_first_tick_outage_holds_the_seeded_start_rate_not_the_floor():
    ctl, wr, m, _ = build([SignalsError("startup race")])
    ctl.tick()
    assert wr.writes[-1] == (5000.0, 1.0)
    assert m.snapshots[-1].rate == 5000.0


def test_keeps_writing_every_tick_through_a_sustained_outage():
    ctl, wr, _, _ = build([SignalsError("down")] * 4)
    for _ in range(4):
        ctl.tick()
    assert len(wr.writes) == 4


def test_write_outage_degrades_but_the_loop_recovers_next_tick():
    ctl, wr, m, _ = build(
        [RawSample(768.0, 100.0, 4000.0), RawSample(768.0, 100.0, 4000.0)], fail_writes={0}
    )
    ctl.tick()
    assert m.snapshots[-1].degraded is True
    assert m.snapshots[-1].error is False
    ctl.tick()
    assert m.snapshots[-1].degraded is False


def test_outage_then_good_sample_resumes_control():
    ctl, _, m, _ = build([SignalsError("x"), RawSample(768.0, 100.0, 4000.0)])
    ctl.tick()
    assert m.snapshots[-1].error is True
    ctl.tick()
    assert m.snapshots[-1].error is False
    assert m.snapshots[-1].regime == Regime.HOLD.value


def test_drain_ewma_smooths_a_spike_rather_than_jumping():
    cfg = make_config(TAU_DRAIN=60)
    ctl, _, m, clk = build([RawSample(768.0, 0.0, 4000.0), RawSample(768.0, 0.0, 8000.0)], cfg=cfg)
    ctl.tick()
    assert 4000.0 < m.snapshots[-1].drain < 5000.0
    first = m.snapshots[-1].drain
    clk.t += cfg.t_ctrl
    ctl.tick()
    assert first < m.snapshots[-1].drain < 8000.0


def test_capacity_holds_through_an_idle_period_so_the_rate_does_not_collapse():
    cfg = make_config(
        RATE_CEILING=8000,
        RATE_FLOOR=100,
        Q_TARGET=768,
        KP=0.02,
        TAU_CAP_UP=0.001,
        TAU_CAP_DOWN=1e9,
    )
    ctl, _, m, clk = build(
        [
            RawSample(ready=768.0, unacked=1000.0, drain=8000.0),
            RawSample(ready=0.0, unacked=0.0, drain=50.0),
        ],
        cfg=cfg,
    )
    ctl.tick()
    assert m.snapshots[-1].capacity == 8000.0
    clk.t += cfg.t_ctrl
    ctl.tick()
    assert m.snapshots[-1].capacity > 7999.0
    assert m.snapshots[-1].rate == 8000.0
    assert m.snapshots[-1].drain < 8000.0


def test_capacity_ratchets_up_fast_and_decays_slow():
    cfg = make_config(TAU_CAP_UP=15, TAU_CAP_DOWN=1e9, START_RATE=5000)
    ctl, _, m, clk = build([RawSample(768.0, 0.0, 9000.0), RawSample(768.0, 0.0, 1000.0)], cfg=cfg)
    ctl.tick()
    up = m.snapshots[-1].capacity
    assert 5000.0 < up < 9000.0
    assert up > 7000.0
    clk.t += cfg.t_ctrl
    ctl.tick()
    assert m.snapshots[-1].capacity > up - 1.0


def test_ceiling_pinned_escalation_fires_after_sustained_pinning(caplog):
    import logging

    cfg = make_config(RATE_CEILING=8000, CEILING_PINNED_TICKS=3)
    ctl, _, m, _ = build([RawSample(768.0, 0.0, 10000.0)] * 4, cfg=cfg)
    with caplog.at_level(logging.ERROR, logger="pot_controller"):
        for _ in range(4):
            ctl.tick()
    assert m.snapshots[0].ceiling_pinned is False
    assert m.snapshots[1].ceiling_pinned is False
    assert m.snapshots[2].ceiling_pinned is True
    assert m.snapshots[-1].rate == 8000.0
    assert any("PINNED at the ceiling" in r.getMessage() for r in caplog.records)
    assert any("partition ingest_seq" in r.getMessage() for r in caplog.records)


def test_not_pinned_when_the_rate_sits_below_the_ceiling():
    cfg = make_config(RATE_CEILING=100000, CEILING_PINNED_TICKS=1)
    ctl, _, m, _ = build([RawSample(768.0, 0.0, 4000.0)] * 2, cfg=cfg)
    ctl.tick()
    ctl.tick()
    assert m.snapshots[-1].ceiling_pinned is False

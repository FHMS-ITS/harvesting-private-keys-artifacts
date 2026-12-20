from pot_controller.control import Bounds, Regime, Signals, next_rate


def bounds(**over):
    base = dict(
        rate_floor=1.0,
        rate_ceiling=20000.0,
        rate_min=1.0,
        q_target=100000.0,
        q_highwater=300000.0,
        kp=0.005,
        kd=0.0,
        highwater_cut=0.5,
    )
    base.update(over)
    return Bounds(**base)


def sig(ready, drain, dqdt=0.0, capacity=None):
    cap = drain if capacity is None else capacity
    return Signals(ready=ready, unacked=0.0, drain=drain, dqdt=dqdt, capacity=cap)


def test_at_target_holds_at_the_measured_drain():
    d = next_rate(sig(ready=100000.0, drain=7800.0), bounds())
    assert d.regime is Regime.HOLD
    assert d.rate == 7800.0


def test_below_target_eases_emission_up_to_fill():
    d = next_rate(sig(ready=50000.0, drain=7800.0), bounds())
    assert d.regime is Regime.FILL
    assert d.rate == 8050.0
    assert d.rate > 7800.0


def test_above_target_eases_emission_down_to_drain():
    d = next_rate(sig(ready=150000.0, drain=7800.0), bounds())
    assert d.regime is Regime.DRAIN
    assert d.rate == 7550.0
    assert d.rate < 7800.0


def test_headroom_leans_above_the_operating_point_when_the_queue_is_empty():
    d = next_rate(sig(ready=0.0, drain=5000.0), bounds())
    assert d.rate == 5000.0 + 0.005 * 100000.0
    assert d.rate > 5000.0


def test_feed_forward_uses_capacity_not_realized_drain():
    d = next_rate(sig(ready=0.0, drain=1700.0, capacity=21000.0), bounds(rate_ceiling=40000.0))
    assert d.rate == 21000.0 + 0.005 * 100000.0
    assert d.rate > 1700.0 + 0.005 * 100000.0


def test_highwater_hard_cuts_on_realized_drain_not_capacity():
    d = next_rate(sig(ready=350000.0, drain=8000.0, capacity=21000.0), bounds())
    assert d.regime is Regime.HIGHWATER
    assert d.rate == 4000.0


def test_highwater_cut_never_below_the_hard_safety_min():
    d = next_rate(sig(ready=350000.0, drain=0.2), bounds())
    assert d.rate == 1.0


def test_rate_is_clamped_to_the_ceiling():
    d = next_rate(sig(ready=100000.0, drain=25000.0), bounds())
    assert d.rate == 20000.0


def test_rate_is_clamped_to_the_floor():
    d = next_rate(sig(ready=250000.0, drain=0.0), bounds())
    assert d.rate == 1.0


def test_d_term_cuts_the_rate_when_depth_is_rising():
    s = sig(ready=100000.0, drain=7800.0, dqdt=200.0)
    with_d = next_rate(s, bounds(kd=1.0))
    without_d = next_rate(s, bounds(kd=0.0))
    assert with_d.rate < without_d.rate
    assert with_d.rate == 7600.0

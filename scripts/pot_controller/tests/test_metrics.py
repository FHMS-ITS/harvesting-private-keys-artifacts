from pot_controller.loop import Snapshot
from pot_controller.metrics import Metrics


def snap(**over):
    base = dict(
        rate=4000.0,
        drain=3858.0,
        capacity=6200.0,
        ready=1500.0,
        unacked=200.0,
        regime="hold",
        error=False,
        degraded=False,
        ceiling_pinned=False,
    )
    base.update(over)
    return Snapshot(**base)


def test_render_before_any_tick_is_safe_and_zeroed():
    text = Metrics().render()
    assert "pot_controller_rate 0" in text
    assert "# TYPE pot_controller_rate gauge" in text


def test_render_exposes_the_published_values():
    m = Metrics()
    m.publish(snap())
    text = m.render()
    assert "pot_controller_rate 4000" in text
    assert "pot_controller_drain_rate 3858" in text
    assert "pot_controller_capacity_est 6200" in text
    assert "pot_controller_queue_ready 1500" in text
    assert "pot_controller_queue_unacked 200" in text
    assert "pot_controller_error 0" in text
    assert "pot_controller_degraded 0" in text
    assert "pot_controller_ceiling_pinned 0" in text
    assert 'pot_controller_regime{regime="hold"} 1' in text


def test_boolean_flags_render_as_one():
    m = Metrics()
    m.publish(snap(error=True, degraded=True, ceiling_pinned=True, regime="hold"))
    text = m.render()
    assert "pot_controller_error 1" in text
    assert "pot_controller_degraded 1" in text
    assert "pot_controller_ceiling_pinned 1" in text
    assert 'pot_controller_regime{regime="hold"} 1' in text

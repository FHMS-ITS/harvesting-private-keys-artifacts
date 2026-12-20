import pytest
from pot_controller.config import Config, ConfigError

REQUIRED_ENV = {
    "BN_POT_CONTROLLER_PROM_URL": "http://prom:9090",
    "BN_POT_CONTROLLER_RATE_FLOOR": "2000",
    "BN_POT_CONTROLLER_RATE_CEILING": "8000",
    "BN_POT_CONTROLLER_Q_TARGET": "768",
    "BN_POT_CONTROLLER_Q_HIGHWATER": "20000",
}


def test_from_env_parses_required_and_defaults_the_tunables():
    cfg = Config.from_env(dict(REQUIRED_ENV))
    assert isinstance(cfg, Config)
    assert cfg.prom_url == "http://prom:9090"
    assert cfg.bounds.rate_floor == 2000.0
    assert cfg.bounds.rate_ceiling == 8000.0
    assert cfg.bounds.q_target == 768.0
    assert cfg.bounds.q_highwater == 20000.0
    assert cfg.redis_url == "redis://shared-pot:6379"
    assert cfg.bounds.kp == 0.02
    assert cfg.t_ctrl > 0
    assert cfg.start_rate == 5000.0
    assert cfg.bounds.q_target < cfg.bounds.q_highwater
    assert cfg.tau_cap_up == 10.0
    assert cfg.tau_cap_down == 900.0
    assert cfg.tau_cap_up < cfg.tau_cap_down


@pytest.mark.parametrize("knob", ["TAU_CAP_UP", "TAU_CAP_DOWN"])
def test_non_positive_capacity_tau_is_fatal(knob):
    env = dict(REQUIRED_ENV)
    env[f"BN_POT_CONTROLLER_{knob}"] = "0"
    with pytest.raises(ConfigError):
        Config.from_env(env)


@pytest.mark.parametrize("missing", sorted(REQUIRED_ENV))
def test_missing_required_knob_is_fatal(missing):
    env = dict(REQUIRED_ENV)
    del env[missing]
    with pytest.raises(ConfigError):
        Config.from_env(env)


@pytest.mark.parametrize("missing", sorted(REQUIRED_ENV))
def test_empty_or_whitespace_required_knob_is_fatal(missing):
    env = dict(REQUIRED_ENV)
    env[missing] = "   "
    with pytest.raises(ConfigError):
        Config.from_env(env)


def test_non_numeric_rate_is_fatal():
    env = dict(REQUIRED_ENV)
    env["BN_POT_CONTROLLER_RATE_FLOOR"] = "banana"
    with pytest.raises(ConfigError):
        Config.from_env(env)


def test_floor_above_ceiling_is_fatal():
    env = dict(REQUIRED_ENV)
    env["BN_POT_CONTROLLER_RATE_FLOOR"] = "9000"
    with pytest.raises(ConfigError):
        Config.from_env(env)


def test_highwater_below_target_is_fatal():
    env = dict(REQUIRED_ENV)
    env["BN_POT_CONTROLLER_Q_HIGHWATER"] = "500"
    with pytest.raises(ConfigError):
        Config.from_env(env)


def test_start_rate_outside_the_rate_band_is_fatal():
    env = dict(REQUIRED_ENV)
    env["BN_POT_CONTROLLER_START_RATE"] = "9000"
    with pytest.raises(ConfigError):
        Config.from_env(env)


def test_q_target_below_the_prefetch_anchor_is_fatal():
    env = dict(REQUIRED_ENV)
    env["BN_POT_CONTROLLER_Q_TARGET"] = "400"
    env["BN_POT_CONTROLLER_Q_HIGHWATER"] = "20000"
    with pytest.raises(ConfigError):
        Config.from_env(env)


def test_prefetch_override_moves_the_q_target_anchor():
    env = dict(REQUIRED_ENV)
    env["BN_POT_CONTROLLER_PREFETCH"] = "512"
    with pytest.raises(ConfigError):
        Config.from_env(env)


@pytest.mark.parametrize("bad", ["9110", "prom:notaport", "host:0", "host:70000", ":9110"])
def test_malformed_metrics_addr_is_fatal(bad):
    env = dict(REQUIRED_ENV)
    env["BN_POT_CONTROLLER_METRICS_ADDR"] = bad
    with pytest.raises(ConfigError):
        Config.from_env(env)

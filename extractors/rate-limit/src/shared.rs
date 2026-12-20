use std::time::{Duration, Instant};

pub const SHARED_POT_KEY: &str = "bn:extractor:shared-pot";

pub const LEASE_SECONDS: f64 = 0.25;

pub const STORE_TIMEOUT: Duration = Duration::from_millis(250);

pub const BACKOFF: Duration = Duration::from_millis(100);

pub const BREAKER_COOLDOWN: f64 = 5.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FailMode {
    #[default]
    Closed,
    Open,
}

impl FailMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim() {
            "closed" => Ok(FailMode::Closed),
            "open" => Ok(FailMode::Open),
            other => Err(format!("must be 'open' or 'closed', got {other:?}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedPotConfig {
    pub url: String,
    pub fail_mode: FailMode,
}

impl SharedPotConfig {
    pub const URL_ENV: &'static str = "BN_EXTRACTOR_SHARED_POT_URL";
    pub const FAIL_MODE_ENV: &'static str = "BN_EXTRACTOR_SHARED_POT_FAIL_MODE";

    fn read(name: &str) -> Result<Option<String>, String> {
        match std::env::var(name) {
            Ok(v) => Ok(Some(v)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} is not valid UTF-8")),
        }
    }

    pub fn from_env() -> Result<Option<Self>, String> {
        let url = Self::read(Self::URL_ENV)?;
        let fail_mode_raw = Self::read(Self::FAIL_MODE_ENV)?;
        match url {
            None => {
                if fail_mode_raw.is_some() {
                    return Err(format!(
                        "{} is set but {} is not — a shared-pot fail-mode has no effect without a URL",
                        Self::FAIL_MODE_ENV,
                        Self::URL_ENV
                    ));
                }
                Ok(None)
            }
            Some(raw) => {
                let url = raw.trim();
                if url.is_empty() {
                    return Err(format!("{} is set but empty/whitespace", Self::URL_ENV));
                }
                let fail_mode = match fail_mode_raw {
                    Some(m) => {
                        FailMode::parse(&m).map_err(|e| format!("{} {e}", Self::FAIL_MODE_ENV))?
                    }
                    None => FailMode::default(),
                };
                Ok(Some(Self {
                    url: url.to_string(),
                    fail_mode,
                }))
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Lease {
    pub granted: u64,
    pub rate: f64,
}

#[derive(Debug)]
pub enum StoreError {
    Transient(String),
    Fatal(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Transient(m) => write!(f, "transient shared-pot store error: {m}"),
            StoreError::Fatal(m) => write!(f, "fatal shared-pot store error: {m}"),
        }
    }
}

impl std::error::Error for StoreError {}

pub trait TokenStore {
    fn lease(&mut self, want: u64) -> Result<Lease, StoreError>;
}

pub trait Timer {
    fn now(&self) -> f64;
    fn sleep(&mut self, secs: f64);
}

#[derive(Debug)]
pub struct RealTimer {
    base: Instant,
}

impl RealTimer {
    pub fn new() -> Self {
        Self {
            base: Instant::now(),
        }
    }
}

impl Default for RealTimer {
    fn default() -> Self {
        Self::new()
    }
}

impl Timer for RealTimer {
    fn now(&self) -> f64 {
        self.base.elapsed().as_secs_f64()
    }
    fn sleep(&mut self, secs: f64) {
        if secs > 0.0 {
            std::thread::sleep(Duration::from_secs_f64(secs));
        }
    }
}

pub trait MetricsSink: Send + Sync {
    fn set_degraded(&self, degraded: bool);
    fn inc_store_errors(&self);
}

pub struct NoopSink;

impl MetricsSink for NoopSink {
    fn set_degraded(&self, _degraded: bool) {}
    fn inc_store_errors(&self) {}
}

#[derive(Debug)]
struct SharedState {
    local: u64,
    last_rate: Option<f64>,
    fail_mode: FailMode,
    degraded: bool,
    degraded_until: f64,
    store_errors: u64,
}

enum AfterLease {
    SleepThenRetry(f64),
    Retry,
}

enum AfterTransient {
    SleepThenRetry(f64),
    ProceedOk,
}

impl SharedState {
    fn new(fail_mode: FailMode) -> Self {
        Self {
            local: 0,
            last_rate: None,
            fail_mode,
            degraded: false,
            degraded_until: 0.0,
            store_errors: 0,
        }
    }

    fn breaker_skip(&self, now: f64) -> bool {
        self.degraded && now < self.degraded_until
    }

    fn want_for(&self, need: u64) -> u64 {
        match self.last_rate {
            Some(rate) => ((rate * LEASE_SECONDS).round() as u64).max(1).max(need),
            None => need,
        }
    }

    fn on_lease(&mut self, lease: Lease, n: u64) -> AfterLease {
        self.last_rate = Some(lease.rate);
        if lease.granted == 0 {
            let need = n - self.local;
            AfterLease::SleepThenRetry(need as f64 / lease.rate)
        } else {
            self.local += lease.granted;
            AfterLease::Retry
        }
    }

    fn on_transient(&mut self, now: f64) -> AfterTransient {
        self.store_errors += 1;
        self.degraded = true;
        match self.fail_mode {
            FailMode::Closed => AfterTransient::SleepThenRetry(BACKOFF.as_secs_f64()),
            FailMode::Open => {
                self.degraded_until = now + BREAKER_COOLDOWN;
                AfterTransient::ProceedOk
            }
        }
    }

    fn on_success(&mut self) {
        self.degraded = false;
        self.degraded_until = 0.0;
    }
}

pub struct SharedPacer<S: TokenStore, T: Timer = RealTimer> {
    store: S,
    timer: T,
    metrics: Box<dyn MetricsSink>,
    state: SharedState,
}

impl<S: TokenStore, T: Timer> SharedPacer<S, T> {
    pub fn new(store: S, timer: T, fail_mode: FailMode, metrics: Box<dyn MetricsSink>) -> Self {
        Self {
            store,
            timer,
            metrics,
            state: SharedState::new(fail_mode),
        }
    }

    pub fn is_degraded(&self) -> bool {
        self.state.degraded
    }

    pub fn store_errors(&self) -> u64 {
        self.state.store_errors
    }

    pub fn charge(&mut self, n: u64) -> Result<(), StoreError> {
        loop {
            let now = self.timer.now();
            if self.state.breaker_skip(now) {
                return Ok(());
            }
            if self.state.local >= n {
                self.state.local -= n;
                return Ok(());
            }
            let need = n - self.state.local;
            let want = self.state.want_for(need);
            match self.store.lease(want) {
                Ok(lease) => {
                    self.state.on_success();
                    self.metrics.set_degraded(false);
                    match self.state.on_lease(lease, n) {
                        AfterLease::SleepThenRetry(secs) => self.timer.sleep(secs),
                        AfterLease::Retry => {}
                    }
                }
                Err(StoreError::Transient(_)) => {
                    self.metrics.inc_store_errors();
                    match self.state.on_transient(now) {
                        AfterTransient::SleepThenRetry(secs) => {
                            self.metrics.set_degraded(true);
                            self.timer.sleep(secs);
                        }
                        AfterTransient::ProceedOk => {
                            self.metrics.set_degraded(true);
                            return Ok(());
                        }
                    }
                }
                Err(e @ StoreError::Fatal(_)) => {
                    self.state.store_errors += 1;
                    self.metrics.inc_store_errors();
                    return Err(e);
                }
            }
        }
    }
}

#[cfg(feature = "shared")]
const LUA_LEASE: &str = include_str!("../lease.lua");

#[cfg(feature = "shared")]
fn decode_lease(status: &str, granted: i64, rate_s: &str) -> Result<Lease, StoreError> {
    match status {
        "OK" => {
            let granted = u64::try_from(granted)
                .map_err(|_| StoreError::Fatal(format!("shared pot returned negative granted {granted}")))?;
            let rate: f64 = rate_s
                .parse()
                .map_err(|e| StoreError::Fatal(format!("shared pot returned unparseable rate {rate_s:?}: {e}")))?;
            if !(rate.is_finite() && rate > 0.0) {
                return Err(StoreError::Fatal(format!("shared pot returned non-positive rate {rate}")));
            }
            Ok(Lease { granted, rate })
        }
        "UNSEEDED" => Err(StoreError::Transient(
            "shared pot has no rate configured (not seeded / mid re-seed); run the deploy/extractors/shared-pot seed".into(),
        )),
        "MISCONFIGURED" => Err(StoreError::Fatal(
            "shared pot mis-seeded: rate/max_burst is not a positive finite number".into(),
        )),
        other => Err(StoreError::Fatal(format!("unexpected shared-pot lease status {other:?}"))),
    }
}

#[cfg(feature = "shared")]
fn classify_redis_err(e: redis::RedisError) -> StoreError {
    let transient = e.is_timeout()
        || e.is_connection_dropped()
        || e.is_connection_refusal()
        || matches!(
            e.kind(),
            redis::ErrorKind::IoError
                | redis::ErrorKind::TryAgain
                | redis::ErrorKind::BusyLoadingError
        );
    if transient {
        StoreError::Transient(e.to_string())
    } else {
        StoreError::Fatal(e.to_string())
    }
}

#[cfg(feature = "shared")]
pub struct RedisStore {
    client: redis::Client,
    conn: Option<redis::Connection>,
    script: redis::Script,
}

#[cfg(feature = "shared")]
impl RedisStore {
    pub fn new(url: &str) -> Result<Self, StoreError> {
        let client = redis::Client::open(url)
            .map_err(|e| StoreError::Fatal(format!("invalid shared-pot URL {url:?}: {e}")))?;
        Ok(Self {
            client,
            conn: None,
            script: redis::Script::new(LUA_LEASE),
        })
    }

    fn conn(&mut self) -> Result<&mut redis::Connection, StoreError> {
        if self.conn.is_none() {
            let c = self
                .client
                .get_connection_with_timeout(STORE_TIMEOUT)
                .map_err(|e| StoreError::Transient(format!("shared-pot connect: {e}")))?;
            c.set_read_timeout(Some(STORE_TIMEOUT))
                .map_err(|e| StoreError::Transient(format!("shared-pot set_read_timeout: {e}")))?;
            c.set_write_timeout(Some(STORE_TIMEOUT))
                .map_err(|e| StoreError::Transient(format!("shared-pot set_write_timeout: {e}")))?;
            self.conn = Some(c);
        }
        match self.conn.as_mut() {
            Some(c) => Ok(c),
            None => unreachable!("conn was assigned immediately above"),
        }
    }
}

#[cfg(feature = "shared")]
impl TokenStore for RedisStore {
    fn lease(&mut self, want: u64) -> Result<Lease, StoreError> {
        let script = self.script.clone();
        let conn = self.conn()?;
        let raw: Result<(String, i64, String), redis::RedisError> =
            script.key(SHARED_POT_KEY).arg(want).invoke(conn);
        match raw {
            Ok((status, granted, rate_s)) => decode_lease(&status, granted, &rate_s),
            Err(e) => {
                self.conn = None;
                Err(classify_redis_err(e))
            }
        }
    }
}

#[cfg(feature = "async")]
pub trait AsyncTokenStore {
    fn lease(
        &mut self,
        want: u64,
    ) -> impl std::future::Future<Output = Result<Lease, StoreError>> + Send;
}

#[cfg(feature = "async")]
pub struct AsyncSharedPacer<S: AsyncTokenStore> {
    store: S,
    base: Instant,
    metrics: Box<dyn MetricsSink>,
    state: SharedState,
}

#[cfg(feature = "async")]
impl<S: AsyncTokenStore> AsyncSharedPacer<S> {
    pub fn new(store: S, fail_mode: FailMode, metrics: Box<dyn MetricsSink>) -> Self {
        Self {
            store,
            base: Instant::now(),
            metrics,
            state: SharedState::new(fail_mode),
        }
    }

    pub fn is_degraded(&self) -> bool {
        self.state.degraded
    }

    pub fn store_errors(&self) -> u64 {
        self.state.store_errors
    }

    pub async fn charge(&mut self, n: u64) -> Result<(), StoreError> {
        loop {
            let now = self.base.elapsed().as_secs_f64();
            if self.state.breaker_skip(now) {
                return Ok(());
            }
            if self.state.local >= n {
                self.state.local -= n;
                return Ok(());
            }
            let need = n - self.state.local;
            let want = self.state.want_for(need);
            match self.store.lease(want).await {
                Ok(lease) => {
                    self.state.on_success();
                    self.metrics.set_degraded(false);
                    match self.state.on_lease(lease, n) {
                        AfterLease::SleepThenRetry(secs) => {
                            tokio::time::sleep(Duration::from_secs_f64(secs)).await
                        }
                        AfterLease::Retry => {}
                    }
                }
                Err(StoreError::Transient(_)) => {
                    self.metrics.inc_store_errors();
                    match self.state.on_transient(now) {
                        AfterTransient::SleepThenRetry(secs) => {
                            self.metrics.set_degraded(true);
                            tokio::time::sleep(Duration::from_secs_f64(secs)).await;
                        }
                        AfterTransient::ProceedOk => {
                            self.metrics.set_degraded(true);
                            return Ok(());
                        }
                    }
                }
                Err(e @ StoreError::Fatal(_)) => {
                    self.state.store_errors += 1;
                    self.metrics.inc_store_errors();
                    return Err(e);
                }
            }
        }
    }
}

#[cfg(all(feature = "shared", feature = "async"))]
pub struct RedisStoreAsync {
    client: redis::Client,
    conn: Option<redis::aio::MultiplexedConnection>,
    script: redis::Script,
}

#[cfg(all(feature = "shared", feature = "async"))]
impl RedisStoreAsync {
    pub fn new(url: &str) -> Result<Self, StoreError> {
        let client = redis::Client::open(url)
            .map_err(|e| StoreError::Fatal(format!("invalid shared-pot URL {url:?}: {e}")))?;
        Ok(Self {
            client,
            conn: None,
            script: redis::Script::new(LUA_LEASE),
        })
    }

    async fn conn(&mut self) -> Result<redis::aio::MultiplexedConnection, StoreError> {
        if self.conn.is_none() {
            let opened = tokio::time::timeout(
                STORE_TIMEOUT,
                self.client.get_multiplexed_async_connection(),
            )
            .await
            .map_err(|_| StoreError::Transient("shared-pot connect timed out".into()))?
            .map_err(|e| StoreError::Transient(format!("shared-pot connect: {e}")))?;
            self.conn = Some(opened);
        }
        match &self.conn {
            Some(c) => Ok(c.clone()),
            None => unreachable!("conn was assigned immediately above"),
        }
    }
}

#[cfg(all(feature = "shared", feature = "async"))]
impl AsyncTokenStore for RedisStoreAsync {
    async fn lease(&mut self, want: u64) -> Result<Lease, StoreError> {
        let mut conn = self.conn().await?;
        let script = self.script.clone();
        let raw: Result<(String, i64, String), redis::RedisError> = match tokio::time::timeout(
            STORE_TIMEOUT,
            script.key(SHARED_POT_KEY).arg(want).invoke_async(&mut conn),
        )
        .await
        {
            Ok(r) => r,
            Err(_elapsed) => {
                self.conn = None;
                return Err(StoreError::Transient("shared-pot lease timed out".into()));
            }
        };
        match raw {
            Ok((status, granted, rate_s)) => decode_lease(&status, granted, &rate_s),
            Err(e) => {
                self.conn = None;
                Err(classify_redis_err(e))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::rc::Rc;

    type Clock = Rc<Cell<f64>>;

    struct FakeTimer {
        clock: Clock,
    }
    impl Timer for FakeTimer {
        fn now(&self) -> f64 {
            self.clock.get()
        }
        fn sleep(&mut self, secs: f64) {
            if secs > 0.0 {
                self.clock.set(self.clock.get() + secs);
            }
        }
    }

    enum Forced {
        Transient,
        Fatal,
    }

    struct FakeStore {
        clock: Clock,
        tokens: f64,
        rate: f64,
        max_burst: f64,
        last: f64,
        forced: std::collections::VecDeque<Forced>,
        calls: u32,
    }
    impl FakeStore {
        fn new(clock: Clock, rate: f64, max_burst: f64, start_tokens: f64) -> Self {
            let last = clock.get();
            Self {
                clock,
                tokens: start_tokens,
                rate,
                max_burst,
                last,
                forced: std::collections::VecDeque::new(),
                calls: 0,
            }
        }
        fn force(&mut self, seq: impl IntoIterator<Item = Forced>) {
            self.forced.extend(seq);
        }
    }
    impl TokenStore for FakeStore {
        fn lease(&mut self, want: u64) -> Result<Lease, StoreError> {
            self.calls += 1;
            if let Some(f) = self.forced.pop_front() {
                return match f {
                    Forced::Transient => Err(StoreError::Transient("forced".into())),
                    Forced::Fatal => Err(StoreError::Fatal("forced".into())),
                };
            }
            let now = self.clock.get();
            let elapsed = (now - self.last).max(0.0);
            self.last = now;
            self.tokens = (self.tokens + self.rate * elapsed).min(self.max_burst);
            let granted = (want as f64).min(self.tokens.floor());
            self.tokens -= granted;
            Ok(Lease {
                granted: granted as u64,
                rate: self.rate,
            })
        }
    }

    fn setup(
        rate: f64,
        max_burst: f64,
        start_tokens: f64,
        mode: FailMode,
    ) -> (Clock, SharedPacer<FakeStore, FakeTimer>) {
        let clock: Clock = Rc::new(Cell::new(0.0));
        let store = FakeStore::new(clock.clone(), rate, max_burst, start_tokens);
        let timer = FakeTimer {
            clock: clock.clone(),
        };
        let pacer = SharedPacer::new(store, timer, mode, Box::new(NoopSink));
        (clock, pacer)
    }

    #[test]
    fn fail_mode_parse() {
        assert_eq!(FailMode::parse("closed").unwrap(), FailMode::Closed);
        assert_eq!(FailMode::parse(" open ").unwrap(), FailMode::Open);
        assert!(FailMode::parse("Open").is_err());
        assert!(FailMode::parse("").is_err());
        assert!(FailMode::parse("halfopen").is_err());
        assert_eq!(FailMode::default(), FailMode::Closed);
    }

    #[test]
    fn shared_pot_config_from_env_boundary() {
        let url = SharedPotConfig::URL_ENV;
        let fm = SharedPotConfig::FAIL_MODE_ENV;
        std::env::remove_var(url);
        std::env::remove_var(fm);
        assert_eq!(SharedPotConfig::from_env().unwrap(), None);
        std::env::set_var(fm, "open");
        assert!(SharedPotConfig::from_env().is_err());
        std::env::remove_var(fm);
        std::env::set_var(url, "redis://shared-pot:6379");
        let cfg = SharedPotConfig::from_env().unwrap().unwrap();
        assert_eq!(cfg.url, "redis://shared-pot:6379");
        assert_eq!(cfg.fail_mode, FailMode::Closed);
        std::env::set_var(fm, "open");
        assert_eq!(
            SharedPotConfig::from_env().unwrap().unwrap().fail_mode,
            FailMode::Open
        );
        std::env::set_var(fm, "banana");
        assert!(SharedPotConfig::from_env().is_err());
        std::env::remove_var(fm);
        std::env::set_var(url, "   ");
        assert!(SharedPotConfig::from_env().is_err());
        std::env::remove_var(url);
        std::env::remove_var(fm);
    }

    #[test]
    fn hot_path_spends_from_the_local_lease_without_hitting_the_store() {
        let (_clock, mut pacer) = setup(100.0, 100.0, 100.0, FailMode::Closed);
        pacer.charge(1).unwrap();
        let after_first = pacer.store.calls;
        assert_eq!(after_first, 1);
        pacer.charge(1).unwrap();
        assert_eq!(pacer.store.calls, 2);
        assert_eq!(pacer.state.local, 24);
        for _ in 0..24 {
            pacer.charge(1).unwrap();
        }
        assert_eq!(pacer.store.calls, 2);
        assert_eq!(pacer.state.local, 0);
    }

    #[test]
    fn empty_pot_sleeps_the_fair_share_then_retries() {
        let (clock, mut pacer) = setup(10.0, 100.0, 0.0, FailMode::Closed);
        pacer.charge(5).unwrap();
        assert!(
            clock.get() >= 0.5 - 1e-9,
            "expected ~0.5s slept, got {}",
            clock.get()
        );
        assert_eq!(pacer.state.local, 0);
    }

    #[test]
    fn big_block_larger_than_a_lease_is_served() {
        let (_clock, mut pacer) = setup(1000.0, 1000.0, 1000.0, FailMode::Closed);
        pacer.charge(1).unwrap();
        pacer.charge(500).unwrap();
        assert!(pacer.state.local <= 1000);
    }

    #[test]
    fn fail_closed_blocks_through_a_transient_outage_then_serves() {
        let (_clock, mut pacer) = setup(100.0, 100.0, 100.0, FailMode::Closed);
        pacer.store.force([Forced::Transient, Forced::Transient]);
        let r = pacer.charge(1);
        assert!(
            r.is_ok(),
            "fail-closed must block+retry, never propagate a transient"
        );
        assert_eq!(pacer.store.calls, 3);
        assert_eq!(pacer.store_errors(), 2);
        assert!(
            !pacer.is_degraded(),
            "degraded clears on the eventual success"
        );
    }

    #[test]
    fn fail_open_latches_the_breaker_and_proceeds_without_underflow() {
        let (clock, mut pacer) = setup(100.0, 100.0, 100.0, FailMode::Open);
        pacer.store.force([Forced::Transient]);
        pacer.charge(5).unwrap();
        assert_eq!(pacer.state.local, 0, "fail-open must not debit local");
        assert!(pacer.is_degraded());
        let calls_after = pacer.store.calls;
        pacer.charge(5).unwrap();
        assert_eq!(
            pacer.store.calls, calls_after,
            "breaker must skip the store while cooling"
        );
        clock.set(clock.get() + BREAKER_COOLDOWN + 0.001);
        pacer.charge(5).unwrap();
        assert!(
            pacer.store.calls > calls_after,
            "breaker half-opens and re-probes after cooldown"
        );
        assert!(!pacer.is_degraded(), "recovers on the successful re-probe");
    }

    #[test]
    fn fatal_propagates_in_both_modes() {
        for mode in [FailMode::Closed, FailMode::Open] {
            let (_clock, mut pacer) = setup(100.0, 100.0, 100.0, mode);
            pacer.store.force([Forced::Fatal]);
            let r = pacer.charge(1);
            assert!(
                matches!(r, Err(StoreError::Fatal(_))),
                "fatal must fail loud in {mode:?}"
            );
        }
    }

    #[test]
    fn want_for_batches_once_the_rate_is_known() {
        let mut s = SharedState::new(FailMode::Closed);
        assert_eq!(s.want_for(3), 3, "before any lease, request exactly need");
        s.last_rate = Some(100.0);
        assert_eq!(s.want_for(3), 25, "rate known: batch round(100*0.25)=25");
        assert_eq!(s.want_for(40), 40, "a big block overrides the batch size");
    }
}

#[cfg(all(test, feature = "shared"))]
mod redis_it {
    use super::*;

    fn redis_container() -> (
        testcontainers::Container<testcontainers_modules::redis::Redis>,
        String,
    ) {
        use testcontainers::runners::SyncRunner;
        use testcontainers_modules::redis::{Redis, REDIS_PORT};
        let node = Redis::default().start().expect("start redis container");
        let port = node
            .get_host_port_ipv4(REDIS_PORT)
            .expect("redis host port");
        let url = format!("redis://127.0.0.1:{port}");
        (node, url)
    }

    fn seed(url: &str, rate: &str, max_burst: &str) {
        let client = redis::Client::open(url).unwrap();
        let mut c = client.get_connection().unwrap();
        redis::cmd("HSET")
            .arg(SHARED_POT_KEY)
            .arg("rate")
            .arg(rate)
            .arg("max_burst")
            .arg(max_burst)
            .query::<()>(&mut c)
            .unwrap();
    }

    #[test]
    fn malformed_url_is_fatal() {
        assert!(matches!(
            RedisStore::new("not-a-url"),
            Err(StoreError::Fatal(_))
        ));
        assert!(matches!(RedisStore::new(""), Err(StoreError::Fatal(_))));
    }

    #[test]
    fn unseeded_pot_is_transient() {
        let (_node, url) = redis_container();
        let mut store = RedisStore::new(&url).unwrap();
        match store.lease(5) {
            Err(StoreError::Transient(_)) => {}
            other => panic!("unseeded pot must be transient, got {other:?}"),
        }
    }

    #[test]
    fn misseed_zero_rate_is_fatal() {
        let (_node, url) = redis_container();
        seed(&url, "0", "100");
        let mut store = RedisStore::new(&url).unwrap();
        assert!(
            matches!(store.lease(5), Err(StoreError::Fatal(_))),
            "rate=0 must be a fatal mis-seed, not a silent stall"
        );
    }

    #[test]
    fn misseed_nonnumeric_rate_is_fatal() {
        let (_node, url) = redis_container();
        seed(&url, "not-a-number", "100");
        let mut store = RedisStore::new(&url).unwrap();
        assert!(matches!(store.lease(5), Err(StoreError::Fatal(_))));
    }

    #[test]
    fn bucket_starts_empty_and_refills_by_elapsed() {
        let (_node, url) = redis_container();
        seed(&url, "100", "100");
        let mut store = RedisStore::new(&url).unwrap();
        let l0 = store.lease(1000).unwrap();
        assert!(
            l0.granted <= 2,
            "empty-init first lease grants ~0, got {}",
            l0.granted
        );
        assert_eq!(l0.rate, 100.0, "rate surfaces from the bucket");
        std::thread::sleep(std::time::Duration::from_millis(400));
        let l1 = store.lease(1000).unwrap();
        assert!(
            (20..=100).contains(&l1.granted),
            "refill-by-elapsed within burst, got {}",
            l1.granted
        );
    }

    #[test]
    fn max_burst_caps_banked_credit() {
        let (_node, url) = redis_container();
        seed(&url, "100", "30");
        let mut store = RedisStore::new(&url).unwrap();
        let _ = store.lease(1).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(700));
        let l = store.lease(1000).unwrap();
        assert!(
            l.granted <= 30,
            "burst caps banked credit at 30, got {}",
            l.granted
        );
        assert!(
            l.granted >= 20,
            "should sit near the 30 cap, got {}",
            l.granted
        );
    }

    #[test]
    fn two_clients_share_one_bucket_atomically() {
        let (_node, url) = redis_container();
        seed(&url, "1000", "50");
        let mut a = RedisStore::new(&url).unwrap();
        let mut b = RedisStore::new(&url).unwrap();
        a.lease(1).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let ga = a.lease(1000).unwrap().granted;
        let gb = b.lease(1000).unwrap().granted;
        assert!(
            ga + gb <= 55,
            "two clients share ONE bucket: {ga}+{gb} exceeds burst+refill"
        );
        assert!(
            ga >= 40,
            "A should drain most of the 50-token bucket, got {ga}"
        );
    }

    #[cfg(feature = "async")]
    #[tokio::test(flavor = "multi_thread")]
    async fn async_pacer_charges_against_a_real_pot() {
        use testcontainers::runners::AsyncRunner;
        use testcontainers_modules::redis::{Redis, REDIS_PORT};
        let node = Redis::default()
            .start()
            .await
            .expect("start redis container");
        let port = node
            .get_host_port_ipv4(REDIS_PORT)
            .await
            .expect("redis host port");
        let url = format!("redis://127.0.0.1:{port}");
        seed(&url, "1000", "1000");
        let store = RedisStoreAsync::new(&url).unwrap();
        let mut pacer = AsyncSharedPacer::new(store, FailMode::Closed, Box::new(NoopSink));
        for _ in 0..5 {
            pacer.charge(10).await.unwrap();
        }
        assert!(!pacer.is_degraded());
    }
}

#[cfg(all(test, feature = "async"))]
mod async_tests {
    use super::*;
    use std::collections::VecDeque;

    struct FakeAsyncStore {
        script: VecDeque<Result<Lease, StoreError>>,
        default_rate: f64,
    }
    impl AsyncTokenStore for FakeAsyncStore {
        async fn lease(&mut self, want: u64) -> Result<Lease, StoreError> {
            match self.script.pop_front() {
                Some(r) => r,
                None => Ok(Lease {
                    granted: want,
                    rate: self.default_rate,
                }),
            }
        }
    }

    fn pacer(
        script: Vec<Result<Lease, StoreError>>,
        mode: FailMode,
    ) -> AsyncSharedPacer<FakeAsyncStore> {
        AsyncSharedPacer::new(
            FakeAsyncStore {
                script: script.into_iter().collect(),
                default_rate: 100.0,
            },
            mode,
            Box::new(NoopSink),
        )
    }

    #[tokio::test]
    async fn async_fail_open_latches_and_does_not_underflow() {
        let mut p = pacer(vec![Err(StoreError::Transient("x".into()))], FailMode::Open);
        p.charge(5).await.unwrap();
        assert_eq!(p.state.local, 0, "fail-open must not debit local");
        assert!(p.is_degraded());
    }

    #[tokio::test]
    async fn async_fatal_propagates() {
        let mut p = pacer(vec![Err(StoreError::Fatal("x".into()))], FailMode::Closed);
        assert!(matches!(p.charge(1).await, Err(StoreError::Fatal(_))));
    }

    #[tokio::test]
    async fn async_fail_closed_blocks_through_transients_then_serves() {
        let mut p = pacer(
            vec![
                Err(StoreError::Transient("x".into())),
                Err(StoreError::Transient("x".into())),
            ],
            FailMode::Closed,
        );
        p.charge(3).await.unwrap();
        assert_eq!(p.store_errors(), 2);
        assert!(!p.is_degraded(), "degraded clears on the eventual success");
    }
}

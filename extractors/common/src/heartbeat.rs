use std::sync::Mutex;
use std::time::{Duration, Instant};

pub trait WindowLabel: Copy + std::fmt::Debug + PartialEq + Eq {
    fn log_field(&self) -> Option<(&'static str, u64)>;
}

impl WindowLabel for () {
    fn log_field(&self) -> Option<(&'static str, u64)> {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Epoch(pub u64);

impl WindowLabel for Epoch {
    fn log_field(&self) -> Option<(&'static str, u64)> {
        Some(("epoch", self.0))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot<L> {
    pub label: L,
    pub cursor: u64,
    pub slots_done: u64,
    pub slots_total: u64,
    pub sigs: u64,
    pub elapsed: Duration,
    pub eta: Option<Duration>,
}

#[derive(Debug)]
pub struct ProgressState<L: WindowLabel = ()> {
    base: Instant,
    inner: Mutex<Inner<L>>,
}

#[derive(Debug)]
struct Inner<L> {
    window: Option<Window<L>>,
    cursor: u64,
    sigs: u64,
}

#[derive(Debug)]
struct Window<L> {
    label: L,
    start: u64,
    end: u64,
    started: Duration,
}

impl<L: WindowLabel> Default for ProgressState<L> {
    fn default() -> Self {
        Self::new()
    }
}

impl<L: WindowLabel> ProgressState<L> {
    pub fn new() -> Self {
        Self {
            base: Instant::now(),
            inner: Mutex::new(Inner {
                window: None,
                cursor: 0,
                sigs: 0,
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner<L>> {
        self.inner
            .lock()
            .expect("ProgressState critical sections cannot panic, so cannot poison the mutex")
    }

    pub fn since_start(&self) -> Duration {
        self.base.elapsed()
    }

    pub fn begin_window(&self, start_slot: u64, end_slot: u64)
    where
        L: Default,
    {
        self.begin_window_labeled_at(L::default(), start_slot, end_slot, self.since_start());
    }

    pub fn begin_window_at(&self, label: L, start_slot: u64, end_slot: u64) {
        self.begin_window_labeled_at(label, start_slot, end_slot, self.since_start());
    }

    pub fn begin_window_labeled_at(&self, label: L, start_slot: u64, end_slot: u64, now: Duration) {
        let mut inner = self.lock();
        inner.window = Some(Window {
            label,
            start: start_slot,
            end: end_slot,
            started: now,
        });
        inner.cursor = start_slot.saturating_sub(1);
    }

    pub fn record_slot(&self, slot: u64, sigs: u64) {
        let mut inner = self.lock();
        inner.cursor = slot;
        inner.sigs = inner.sigs.saturating_add(sigs);
    }

    pub fn snapshot(&self) -> Option<Snapshot<L>> {
        self.snapshot_at(self.since_start())
    }

    pub fn snapshot_at(&self, now: Duration) -> Option<Snapshot<L>> {
        let (label, start, end, started, cursor, sigs) = {
            let inner = self.lock();
            let window = inner.window.as_ref()?;
            (
                window.label,
                window.start,
                window.end,
                window.started,
                inner.cursor,
                inner.sigs,
            )
        };

        let slots_total = end.saturating_add(1).saturating_sub(start);
        let slots_done = cursor
            .saturating_add(1)
            .saturating_sub(start)
            .min(slots_total);
        let elapsed = now.saturating_sub(started);

        Some(Snapshot {
            label,
            cursor,
            slots_done,
            slots_total,
            sigs,
            elapsed,
            eta: project_eta(slots_done, slots_total, elapsed),
        })
    }
}

pub fn project_eta(slots_done: u64, slots_total: u64, elapsed: Duration) -> Option<Duration> {
    if slots_done == 0 {
        return None;
    }
    let remaining = slots_total.saturating_sub(slots_done);
    Some(Duration::from_secs_f64(
        elapsed.as_secs_f64() * remaining as f64 / slots_done as f64,
    ))
}

pub fn format_duration(d: Duration) -> String {
    let secs = d.as_secs();
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    if h > 0 {
        format!("{h}h{m:02}m")
    } else if m > 0 {
        format!("{m}m{s:02}s")
    } else {
        format!("{s}s")
    }
}

fn percent(slots_done: u64, slots_total: u64) -> f64 {
    if slots_total == 0 {
        return 0.0;
    }
    slots_done as f64 * 100.0 / slots_total as f64
}

pub fn log_snapshot<L: WindowLabel>(snap: &Snapshot<L>) {
    let eta = snap
        .eta
        .map(format_duration)
        .unwrap_or_else(|| "unknown".to_string());
    match snap.label.log_field() {
        Some((_field, value)) => tracing::info!(
            epoch = value,
            slot = snap.cursor,
            slots = %format_args!("{}/{}", snap.slots_done, snap.slots_total),
            pct = %format_args!("{:.1}%", percent(snap.slots_done, snap.slots_total)),
            sigs = snap.sigs,
            elapsed = %format_duration(snap.elapsed),
            eta = %eta,
            "extract progress",
        ),
        None => tracing::info!(
            slot = snap.cursor,
            slots = %format_args!("{}/{}", snap.slots_done, snap.slots_total),
            pct = %format_args!("{:.1}%", percent(snap.slots_done, snap.slots_total)),
            sigs = snap.sigs,
            elapsed = %format_duration(snap.elapsed),
            eta = %eta,
            "extract progress",
        ),
    }
}

pub fn spawn<L: WindowLabel + Send + 'static>(
    state: std::sync::Arc<ProgressState<L>>,
    interval: Duration,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("progress-heartbeat".to_string())
        .spawn(move || loop {
            std::thread::sleep(interval);
            match state.snapshot() {
                Some(snap) => log_snapshot(&snap),
                None => tracing::info!(
                    elapsed = %format_duration(state.since_start()),
                    "extract progress: no window started yet",
                ),
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_extrapolates_eta_from_the_windows_slot_rate_unlabeled() {
        let state: ProgressState<()> = ProgressState::new();
        state.begin_window_labeled_at((), 100, 199, Duration::ZERO);
        state.record_slot(124, 10);

        let snap = state
            .snapshot_at(Duration::from_secs(50))
            .expect("a window has begun");

        assert_eq!(snap.label, ());
        assert_eq!(snap.cursor, 124);
        assert_eq!(snap.slots_done, 25);
        assert_eq!(snap.slots_total, 100);
        assert_eq!(snap.sigs, 10);
        assert_eq!(snap.elapsed, Duration::from_secs(50));
        assert_eq!(
            snap.eta,
            Some(Duration::from_secs(150)),
            "25 slots in 50s -> 0.5 slot/s -> the remaining 75 slots take 150s"
        );
    }

    #[test]
    fn snapshot_carries_the_epoch_label_when_present() {
        let state: ProgressState<Epoch> = ProgressState::new();
        state.begin_window_labeled_at(Epoch(300), 100, 199, Duration::ZERO);
        state.record_slot(124, 10);

        let snap = state
            .snapshot_at(Duration::from_secs(50))
            .expect("a window has begun");

        assert_eq!(snap.label, Epoch(300));
        assert_eq!(snap.label.log_field(), Some(("epoch", 300)));
        assert_eq!(snap.slots_done, 25);
        assert_eq!(snap.eta, Some(Duration::from_secs(150)));
    }

    #[test]
    fn begin_window_defaults_the_unit_label() {
        let state: ProgressState<()> = ProgressState::new();
        state.begin_window(10, 19);
        let snap = state.snapshot().expect("a window has begun");
        assert_eq!(snap.label, ());
        assert_eq!(snap.slots_total, 10);
    }

    #[test]
    fn eta_is_absent_until_a_slot_is_done() {
        let state: ProgressState<()> = ProgressState::new();
        state.begin_window_labeled_at((), 100, 199, Duration::ZERO);

        let snap = state
            .snapshot_at(Duration::from_secs(7200))
            .expect("a window has begun");

        assert_eq!(snap.slots_done, 0, "no block has arrived");
        assert_eq!(snap.slots_total, 100);
        assert_eq!(snap.sigs, 0);
        assert_eq!(snap.elapsed, Duration::from_secs(7200), "still counting");
        assert_eq!(snap.eta, None, "no rate yet -> no estimate, not a guess");
    }

    #[test]
    fn snapshot_is_absent_before_the_first_window_begins() {
        let state: ProgressState<Epoch> = ProgressState::new();
        assert!(state.snapshot_at(Duration::from_secs(30)).is_none());
    }

    #[test]
    fn durations_render_coarsely_at_the_scale_that_fits() {
        assert_eq!(format_duration(Duration::from_secs(45)), "45s");
        assert_eq!(format_duration(Duration::from_secs(750)), "12m30s");
        assert_eq!(format_duration(Duration::from_secs(7440)), "2h04m");
        assert_eq!(format_duration(Duration::from_secs(7200)), "2h00m");
        assert_eq!(format_duration(Duration::ZERO), "0s");
    }

    #[test]
    fn each_window_restarts_the_elapsed_clock() {
        let state: ProgressState<Epoch> = ProgressState::new();
        state.begin_window_labeled_at(Epoch(300), 100, 199, Duration::ZERO);
        state.record_slot(199, 5);

        state.begin_window_labeled_at(Epoch(301), 200, 299, Duration::from_secs(3600));
        state.record_slot(224, 7);

        let snap = state
            .snapshot_at(Duration::from_secs(3610))
            .expect("second window begun");

        assert_eq!(snap.label, Epoch(301));
        assert_eq!(snap.slots_done, 25, "25 slots into the *new* window");
        assert_eq!(
            snap.elapsed,
            Duration::from_secs(10),
            "elapsed is measured from the second window's start, not the process's"
        );
        assert_eq!(
            snap.sigs, 12,
            "the signature total is process-lifetime, not per-window"
        );
    }
}

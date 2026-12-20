pub use extractor_common::keycount::PerKeyCounter;

pub const SLOTS_PER_EPOCH: u64 = 432_000;

pub fn slot_to_epoch(slot: u64) -> u64 {
    slot / SLOTS_PER_EPOCH
}

pub fn epoch_start_slot(epoch: u64) -> u64 {
    epoch * SLOTS_PER_EPOCH
}

pub fn epoch_end_slot(epoch: u64) -> u64 {
    epoch_start_slot(epoch) + SLOTS_PER_EPOCH - 1
}

pub fn should_process_epoch(
    epoch: u64,
    min_epoch: Option<u64>,
    max_epoch: Option<u64>,
    stride: u64,
) -> bool {
    if min_epoch.is_some_and(|min| epoch < min) {
        return false;
    }
    if max_epoch.is_some_and(|max| epoch > max) {
        return false;
    }
    let anchor = min_epoch.unwrap_or(0);
    (epoch - anchor).is_multiple_of(stride)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stride_selects_every_nth_epoch_from_the_anchor() {
        assert!(should_process_epoch(10, Some(10), Some(20), 5));
        assert!(should_process_epoch(15, Some(10), Some(20), 5));
        assert!(should_process_epoch(20, Some(10), Some(20), 5));
        assert!(!should_process_epoch(11, Some(10), Some(20), 5));
        assert!(!should_process_epoch(14, Some(10), Some(20), 5));
    }

    #[test]
    fn out_of_range_epochs_are_excluded_regardless_of_stride() {
        assert!(!should_process_epoch(9, Some(10), Some(20), 5));
        assert!(!should_process_epoch(21, Some(10), Some(20), 5));
    }

    #[test]
    fn no_bounds_and_stride_one_processes_every_epoch() {
        for epoch in 0..50 {
            assert!(should_process_epoch(epoch, None, None, 1));
        }
    }
}

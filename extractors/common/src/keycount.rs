use std::collections::HashMap;

#[derive(Default)]
pub struct PerKeyCounter {
    counts: HashMap<[u8; 32], u64>,
}

impl PerKeyCounter {
    pub fn allow(&mut self, pubkey: [u8; 32], max_sigs_per_key: Option<u64>) -> bool {
        let Some(max) = max_sigs_per_key else {
            return true;
        };
        let count = self.counts.entry(pubkey).or_insert(0);
        if *count >= max {
            return false;
        }
        *count += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_key_counter_caps_independently_per_pubkey() {
        let mut counter = PerKeyCounter::default();
        let a = [0xAAu8; 32];
        let b = [0xBBu8; 32];

        assert!(counter.allow(a, Some(2)));
        assert!(counter.allow(a, Some(2)));
        assert!(!counter.allow(a, Some(2)), "a is capped at 2");
        assert!(counter.allow(b, Some(2)), "b has its own independent count");
    }

    #[test]
    fn per_key_counter_uncapped_when_max_is_none() {
        let mut counter = PerKeyCounter::default();
        let pubkey = [0xCCu8; 32];
        for _ in 0..100 {
            assert!(counter.allow(pubkey, None));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Advance {
    pub watermark: u64,
    pub newly_confirmed_sigs: u64,
}

#[derive(Debug)]
pub struct WatermarkTracker<A> {
    base: u64,
    base_anchor: A,
    slots: Vec<u64>,
    anchors: Vec<A>,
    sigs: Vec<u64>,
    acked: Vec<bool>,
    frontier: usize,
    confirmed_sigs: u64,
}

impl<A: Clone> WatermarkTracker<A> {
    pub fn new(base: u64, base_anchor: A) -> Self {
        Self {
            base,
            base_anchor,
            slots: Vec::new(),
            anchors: Vec::new(),
            sigs: Vec::new(),
            acked: Vec::new(),
            frontier: 0,
            confirmed_sigs: 0,
        }
    }

    pub fn enqueue(&mut self, slot: u64, anchor: A, sigs: u64) -> usize {
        let seq = self.slots.len();
        self.slots.push(slot);
        self.anchors.push(anchor);
        self.sigs.push(sigs);
        self.acked.push(false);
        seq
    }

    pub fn ack(&mut self, seq: usize) -> Option<Advance> {
        debug_assert!(seq < self.acked.len(), "ack of un-enqueued seq {seq}");
        debug_assert!(!self.acked[seq], "double ack of seq {seq}");
        self.acked[seq] = true;
        if seq != self.frontier {
            return None;
        }
        let mut newly_confirmed_sigs = 0;
        while self.frontier < self.acked.len() && self.acked[self.frontier] {
            newly_confirmed_sigs += self.sigs[self.frontier];
            self.confirmed_sigs += self.sigs[self.frontier];
            self.frontier += 1;
        }
        Some(Advance {
            watermark: self.watermark(),
            newly_confirmed_sigs,
        })
    }

    pub fn watermark(&self) -> u64 {
        if self.frontier == 0 {
            self.base
        } else {
            self.slots[self.frontier - 1]
        }
    }

    pub fn watermark_point(&self) -> (u64, A) {
        if self.frontier == 0 {
            (self.base, self.base_anchor.clone())
        } else {
            (
                self.slots[self.frontier - 1],
                self.anchors[self.frontier - 1].clone(),
            )
        }
    }

    pub fn confirmed_sigs(&self) -> u64 {
        self.confirmed_sigs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watermark_stops_at_the_first_unacked_seq() {
        let mut t = WatermarkTracker::new(100, vec![0x00]);
        let s0 = t.enqueue(101, vec![101], 3);
        let s1 = t.enqueue(150, vec![150], 5);
        let s2 = t.enqueue(151, vec![151], 7);

        assert_eq!(t.watermark(), 100, "nothing acked yet -> still at base");
        assert_eq!(
            t.watermark_point(),
            (100, vec![0x00]),
            "nothing acked -> the base point (slot + base anchor)"
        );

        assert_eq!(t.ack(s2), None);
        assert_eq!(t.watermark(), 100, "an ack past the frontier moves nothing");

        assert_eq!(
            t.ack(s0),
            Some(Advance {
                watermark: 101,
                newly_confirmed_sigs: 3
            })
        );
        assert_eq!(t.watermark(), 101);

        assert_eq!(
            t.ack(s1),
            Some(Advance {
                watermark: 151,
                newly_confirmed_sigs: 12
            })
        );
        assert_eq!(t.watermark(), 151);
        assert_eq!(
            t.watermark_point(),
            (151, vec![151]),
            "the resume point carries seq s2's own anchor, not a slot-looked-up one"
        );
        assert_eq!(t.confirmed_sigs(), 15);
    }

    #[test]
    fn repeated_slot_keeps_distinct_resume_hashes() {
        let mut t = WatermarkTracker::new(0, vec![]);
        let ebb = t.enqueue(21600, vec![0xEB], 0);
        let first = t.enqueue(21600, vec![0xF1], 2);

        assert_eq!(
            t.ack(ebb),
            Some(Advance {
                watermark: 21600,
                newly_confirmed_sigs: 0
            })
        );
        assert_eq!(t.watermark_point(), (21600, vec![0xEB]));

        assert_eq!(
            t.ack(first),
            Some(Advance {
                watermark: 21600,
                newly_confirmed_sigs: 2
            })
        );
        assert_eq!(t.watermark_point(), (21600, vec![0xF1]));
    }

    #[test]
    fn in_order_acks_advance_one_slot_at_a_time() {
        let mut t = WatermarkTracker::new(0, vec![]);
        let s0 = t.enqueue(10, vec![10], 2);
        let s1 = t.enqueue(20, vec![20], 4);

        assert_eq!(
            t.ack(s0),
            Some(Advance {
                watermark: 10,
                newly_confirmed_sigs: 2
            })
        );
        assert_eq!(
            t.ack(s1),
            Some(Advance {
                watermark: 20,
                newly_confirmed_sigs: 4
            })
        );
        assert_eq!(t.confirmed_sigs(), 6);
    }

    #[test]
    fn a_never_acked_seq_pins_the_watermark_forever() {
        let mut t = WatermarkTracker::new(500, vec![]);
        let _s0_never_acks = t.enqueue(501, vec![1], 1);
        let s1 = t.enqueue(502, vec![2], 1);
        let s2 = t.enqueue(503, vec![3], 1);

        assert_eq!(t.ack(s1), None);
        assert_eq!(t.ack(s2), None);
        assert_eq!(
            t.watermark(),
            500,
            "with seq 0 never acked, the anchor never advances past base"
        );
        assert_eq!(t.confirmed_sigs(), 0);
    }

    #[test]
    fn unit_anchor_instantiation_tracks_bare_slots() {
        let mut t = WatermarkTracker::new(100, ());
        let s0 = t.enqueue(101, (), 3);
        let s1 = t.enqueue(150, (), 5);

        assert_eq!(t.watermark(), 100);
        assert_eq!(t.watermark_point(), (100, ()));
        assert_eq!(
            t.ack(s0),
            Some(Advance {
                watermark: 101,
                newly_confirmed_sigs: 3
            })
        );
        assert_eq!(
            t.ack(s1),
            Some(Advance {
                watermark: 150,
                newly_confirmed_sigs: 5
            })
        );
        assert_eq!(t.watermark_point(), (150, ()));
        assert_eq!(t.confirmed_sigs(), 8);
    }
}

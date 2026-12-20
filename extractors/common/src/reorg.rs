use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeightHash<H, B> {
    pub height: H,
    pub hash: B,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RingBuffer<H, B> {
    capacity: usize,
    entries: VecDeque<HeightHash<H, B>>,
}

impl<H, B> RingBuffer<H, B>
where
    H: Copy
        + Ord
        + Eq
        + std::hash::Hash
        + Serialize
        + DeserializeOwned
        + std::fmt::Display
        + std::fmt::Debug,
    B: Copy + Eq + Serialize + DeserializeOwned,
{
    pub fn new(capacity: usize) -> Self {
        assert!(capacity > 0, "RingBuffer capacity must be > 0");
        Self {
            capacity,
            entries: VecDeque::with_capacity(capacity),
        }
    }

    pub fn push(&mut self, height: H, hash: B) -> Result<(), RingPushError<H>> {
        if let Some(back) = self.entries.back() {
            if height <= back.height {
                return Err(RingPushError::OutOfOrder {
                    new_height: height,
                    prev_height: back.height,
                });
            }
        }
        if self.entries.len() == self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(HeightHash { height, hash });
        Ok(())
    }

    pub fn rewrite_from(
        &mut self,
        divergent_height: H,
        canonical: &[HeightHash<H, B>],
    ) -> Result<(), RingPushError<H>> {
        while let Some(back) = self.entries.back() {
            if back.height >= divergent_height {
                self.entries.pop_back();
            } else {
                break;
            }
        }
        for hh in canonical {
            self.push(hh.height, hh.hash)?;
        }
        Ok(())
    }

    pub fn heights(&self) -> Vec<H> {
        self.entries.iter().map(|e| e.height).collect()
    }

    pub fn snapshot(&self) -> Vec<HeightHash<H, B>> {
        self.entries.iter().copied().collect()
    }

    pub fn highest(&self) -> Option<H> {
        self.entries.back().map(|e| e.height)
    }

    pub fn push_if_linked(
        &mut self,
        height: H,
        hash: B,
        parent_hash: B,
    ) -> Result<LinkedPush, RingPushError<H>> {
        if let Some(back) = self.entries.back() {
            if height <= back.height {
                return Err(RingPushError::OutOfOrder {
                    new_height: height,
                    prev_height: back.height,
                });
            }
            if parent_hash != back.hash {
                return Ok(LinkedPush::LinkBroken);
            }
        }
        if self.entries.len() == self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(HeightHash { height, hash });
        Ok(LinkedPush::Pushed)
    }

    pub fn lowest(&self) -> Option<H> {
        self.entries.front().map(|e| e.height)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn find_divergence(&self, fresh: &[(H, B)]) -> Option<H> {
        let mut by_height = std::collections::HashMap::with_capacity(fresh.len());
        for (h, hash) in fresh {
            by_height.insert(*h, *hash);
        }
        for entry in &self.entries {
            match by_height.get(&entry.height) {
                Some(canonical) if *canonical == entry.hash => {}
                Some(_) => return Some(entry.height),
                None => return Some(entry.height),
            }
        }
        None
    }

    pub fn find_divergence_present_only(&self, fresh: &[(H, B)]) -> Option<H> {
        let mut by_height = std::collections::HashMap::with_capacity(fresh.len());
        for (h, hash) in fresh {
            by_height.insert(*h, *hash);
        }
        for entry in &self.entries {
            if let Some(canonical) = by_height.get(&entry.height) {
                if *canonical != entry.hash {
                    return Some(entry.height);
                }
            }
        }
        None
    }

    pub fn hash_at(&self, height: H) -> Option<B> {
        self.entries
            .iter()
            .find(|e| e.height == height)
            .map(|e| e.hash)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RingPushError<H: std::fmt::Display + std::fmt::Debug> {
    #[error(
        "out-of-order push: new height {new_height} is not strictly above previous {prev_height}"
    )]
    OutOfOrder { new_height: H, prev_height: H },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkedPush {
    Pushed,
    LinkBroken,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(byte: u8) -> [u8; 4] {
        [byte; 4]
    }

    #[test]
    fn matching_canonical_reports_no_divergence() {
        let mut buf: RingBuffer<u32, [u8; 4]> = RingBuffer::new(4);
        for i in 10u32..14 {
            buf.push(i, h(i as u8)).unwrap();
        }
        let fresh: Vec<_> = (10u32..14).map(|i| (i, h(i as u8))).collect();
        assert_eq!(buf.find_divergence(&fresh), None);
    }

    #[test]
    fn lowest_divergent_height_wins() {
        let mut buf: RingBuffer<u32, [u8; 4]> = RingBuffer::new(4);
        for i in 100u32..104 {
            buf.push(i, h(i as u8)).unwrap();
        }
        let fresh = vec![(100, h(100)), (101, h(101)), (102, h(0xff)), (103, h(0xee))];
        assert_eq!(buf.find_divergence(&fresh), Some(102));
    }

    #[test]
    fn missing_canonical_height_is_divergence() {
        let mut buf: RingBuffer<u32, [u8; 4]> = RingBuffer::new(4);
        buf.push(50, h(1)).unwrap();
        buf.push(51, h(2)).unwrap();
        let fresh = vec![(50, h(1))];
        assert_eq!(buf.find_divergence(&fresh), Some(51));
    }

    #[test]
    fn present_only_ignores_absent_height() {
        let mut buf: RingBuffer<u32, [u8; 4]> = RingBuffer::new(4);
        buf.push(50, h(1)).unwrap();
        buf.push(51, h(2)).unwrap();
        let fresh = vec![(50, h(1))];
        assert_eq!(
            buf.find_divergence_present_only(&fresh),
            None,
            "an absent (null/above-head) buffered height is not a reorg",
        );
        assert_eq!(buf.find_divergence(&fresh), Some(51));
    }

    #[test]
    fn present_only_flags_present_but_different_lowest_first() {
        let mut buf: RingBuffer<u32, [u8; 4]> = RingBuffer::new(4);
        for i in 100u32..104 {
            buf.push(i, h(i as u8)).unwrap();
        }
        let fresh = vec![(100, h(100)), (101, h(0xff)), (102, h(0xee))];
        assert_eq!(
            buf.find_divergence_present_only(&fresh),
            Some(101),
            "the lowest present-but-different height wins over a higher one and an absent one",
        );
    }

    #[test]
    fn present_only_all_match_reports_none() {
        let mut buf: RingBuffer<u32, [u8; 4]> = RingBuffer::new(4);
        for i in 10u32..14 {
            buf.push(i, h(i as u8)).unwrap();
        }
        let fresh: Vec<_> = (10u32..14).map(|i| (i, h(i as u8))).collect();
        assert_eq!(buf.find_divergence_present_only(&fresh), None);
    }

    #[test]
    fn hash_at_returns_buffered_hash_or_none() {
        let mut buf: RingBuffer<u32, [u8; 4]> = RingBuffer::new(4);
        buf.push(70, h(0xa1)).unwrap();
        buf.push(71, h(0xa2)).unwrap();
        assert_eq!(buf.hash_at(70), Some(h(0xa1)));
        assert_eq!(buf.hash_at(71), Some(h(0xa2)));
        assert_eq!(buf.hash_at(72), None, "height not in the ring");
        assert_eq!(buf.hash_at(69), None, "height below the ring");
    }

    #[test]
    fn push_if_linked_appends_when_parent_matches() {
        let mut buf: RingBuffer<u32, [u8; 4]> = RingBuffer::new(4);
        assert_eq!(
            buf.push_if_linked(70, h(0x70), h(0x6f)).unwrap(),
            LinkedPush::Pushed,
            "first block into an empty ring links to nothing",
        );
        assert_eq!(
            buf.push_if_linked(71, h(0x71), h(0x70)).unwrap(),
            LinkedPush::Pushed,
        );
        assert_eq!(buf.heights(), vec![70, 71]);
        assert_eq!(buf.highest(), Some(71));
    }

    #[test]
    fn push_if_linked_rejects_broken_link_without_pushing() {
        let mut buf: RingBuffer<u32, [u8; 4]> = RingBuffer::new(4);
        buf.push(70, h(0x70)).unwrap();
        buf.push(71, h(0x71)).unwrap();
        assert_eq!(
            buf.push_if_linked(72, h(0x72), h(0xff)).unwrap(),
            LinkedPush::LinkBroken,
        );
        assert_eq!(
            buf.heights(),
            vec![70, 71],
            "a broken link leaves the ring unchanged (still a valid chain)",
        );
        assert_eq!(buf.highest(), Some(71), "tip not advanced past the break");
    }

    #[test]
    fn push_if_linked_errors_on_out_of_order_height() {
        let mut buf: RingBuffer<u32, [u8; 4]> = RingBuffer::new(4);
        buf.push(70, h(0x70)).unwrap();
        let err = buf.push_if_linked(70, h(0x99), h(0x70)).unwrap_err();
        match err {
            RingPushError::OutOfOrder {
                new_height: 70,
                prev_height: 70,
            } => {}
            other => panic!("unexpected error variant: {other:?}"),
        }
    }

    #[test]
    fn capacity_evicts_oldest_on_overflow() {
        let mut buf: RingBuffer<u32, [u8; 4]> = RingBuffer::new(3);
        for i in 0u32..5 {
            buf.push(i, h(i as u8)).unwrap();
        }
        assert_eq!(buf.len(), 3);
        assert_eq!(buf.heights(), vec![2, 3, 4]);
        assert_eq!(buf.highest(), Some(4));
        assert_eq!(buf.lowest(), Some(2));
    }

    #[test]
    fn out_of_order_push_errors() {
        let mut buf: RingBuffer<u32, [u8; 4]> = RingBuffer::new(4);
        buf.push(10, h(1)).unwrap();
        let err = buf.push(10, h(2)).unwrap_err();
        match err {
            RingPushError::OutOfOrder {
                new_height: 10,
                prev_height: 10,
            } => {}
            other => panic!("unexpected error variant: {other:?}"),
        }
    }

    #[test]
    fn rewrite_from_replaces_diverged_tail() {
        let mut buf: RingBuffer<u32, [u8; 4]> = RingBuffer::new(6);
        for i in 200u32..206 {
            buf.push(i, h(i as u8)).unwrap();
        }
        let canonical = vec![
            HeightHash {
                height: 202,
                hash: h(0xaa),
            },
            HeightHash {
                height: 203,
                hash: h(0xbb),
            },
            HeightHash {
                height: 204,
                hash: h(0xcc),
            },
            HeightHash {
                height: 205,
                hash: h(0xdd),
            },
            HeightHash {
                height: 206,
                hash: h(0xee),
            },
        ];
        buf.rewrite_from(202, &canonical).unwrap();
        let snap = buf.snapshot();
        assert_eq!(snap.len(), 6);
        assert_eq!(snap[0].height, 201);
        assert_eq!(snap[0].hash, h(201));
        assert_eq!(snap[5].height, 206);
        assert_eq!(snap[5].hash, h(0xee));
    }

    #[test]
    fn rewrite_from_empty_truncates_tail() {
        let mut buf: RingBuffer<u32, [u8; 4]> = RingBuffer::new(6);
        for i in 200u32..206 {
            buf.push(i, h(i as u8)).unwrap();
        }
        buf.rewrite_from(203, &[]).unwrap();
        assert_eq!(buf.heights(), vec![200, 201, 202]);
    }

    #[test]
    fn u64_heights_instantiate_and_serde_round_trip() {
        let mut buf: RingBuffer<u64, [u8; 4]> = RingBuffer::new(4);
        buf.push(12_341, h(0xa1)).unwrap();
        buf.push(12_342, h(0xa2)).unwrap();
        assert_eq!(buf.highest(), Some(12_342));
        assert_eq!(
            buf.find_divergence(&[(12_341, h(0xa1)), (12_342, h(0xa2))]),
            None
        );

        let json = serde_json::to_string(&buf).unwrap();
        let back: RingBuffer<u64, [u8; 4]> = serde_json::from_str(&json).unwrap();
        assert_eq!(back.heights(), vec![12_341, 12_342]);
        assert_eq!(back.snapshot()[1].hash, h(0xa2));
    }
}

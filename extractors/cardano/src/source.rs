use pallas::ledger::traverse::{MultiEraBlock, MultiEraHeader};
use pallas::network::facades::PeerClient;
use pallas::network::miniprotocols::chainsync::{HeaderContent, NextResponse};
use pallas::network::miniprotocols::Point;

#[derive(Debug, Clone)]
pub struct RawBlock {
    pub slot: u64,
    pub hash: Vec<u8>,
    pub bytes: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    #[error("connect to cardano node at {addr}: {message}")]
    Connect { addr: String, message: String },
    #[error("chainsync find_intersect: {message}")]
    Intersect { message: String },
    #[error(
        "resume point (slot {slot}) is not on the node's chain — an immutable point should always \
         intersect; refusing to silently restart from genesis"
    )]
    NoIntersection { slot: u64 },
    #[error("chainsync request_next: {message}")]
    ChainSync { message: String },
    #[error("decode block header at slot {slot}: {message}")]
    HeaderDecode { slot: u64, message: String },
    #[error("blockfetch request_range [{start}..{end}]: {message}")]
    BlockFetch {
        start: u64,
        end: u64,
        message: String,
    },
}

pub struct BlockStream<'a> {
    pub tip_slot: Option<u64>,
    pub resume_point: Option<(u64, Vec<u8>)>,
    pub blocks: Box<dyn Iterator<Item = Result<RawBlock, SourceError>> + 'a>,
}

pub trait BlockSource {
    fn stream_blocks(&self, candidates: &[(u64, Vec<u8>)]) -> Result<BlockStream<'_>, SourceError>;
}

pub struct N2nBlockSource {
    addr: String,
    magic: u64,
    immutable_lag: u64,
    runtime: tokio::runtime::Handle,
}

impl N2nBlockSource {
    pub fn new(
        addr: impl Into<String>,
        magic: u64,
        immutable_lag: u64,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self {
            addr: addr.into(),
            magic,
            immutable_lag,
            runtime,
        }
    }

    fn first_block_point_after_origin(
        &self,
        peer: &mut PeerClient,
    ) -> Result<(u64, Vec<u8>), SourceError> {
        loop {
            let next = self
                .runtime
                .block_on(peer.chainsync().request_or_await_next())
                .map_err(|e| SourceError::ChainSync {
                    message: e.to_string(),
                })?;
            match next {
                NextResponse::RollForward(header, _tip) => {
                    let (slot, hash, _number) = header_info(&header)?;
                    return Ok((slot, hash));
                }
                NextResponse::RollBackward(_point, _tip) => continue,
                NextResponse::Await => return Err(SourceError::NoIntersection { slot: 0 }),
            }
        }
    }
}

impl BlockSource for N2nBlockSource {
    fn stream_blocks(&self, candidates: &[(u64, Vec<u8>)]) -> Result<BlockStream<'_>, SourceError> {
        let mut peer = self
            .runtime
            .block_on(PeerClient::connect(&self.addr, self.magic))
            .map_err(|e| SourceError::Connect {
                addr: self.addr.clone(),
                message: e.to_string(),
            })?;

        let origin_start = candidates.is_empty();
        let intersect_points: Vec<Point> = if origin_start {
            vec![Point::Origin]
        } else {
            candidates
                .iter()
                .map(|(slot, hash)| Point::Specific(*slot, hash.clone()))
                .collect()
        };

        let (found, tip) = self
            .runtime
            .block_on(peer.chainsync().find_intersect(intersect_points))
            .map_err(|e| SourceError::Intersect {
                message: e.to_string(),
            })?;

        let resolved: Option<(u64, Vec<u8>)> = if origin_start {
            None
        } else {
            match found {
                Some(Point::Specific(slot, hash)) => Some((slot, hash)),
                _ => {
                    let newest_slot = candidates.first().map(|(s, _)| *s).unwrap_or(0);
                    return Err(SourceError::NoIntersection { slot: newest_slot });
                }
            }
        };

        let tip_point = tip.0.clone();
        let tip_slot = tip_point.slot_or_default();
        let frontier_block_number = tip.1.saturating_sub(self.immutable_lag);

        let (start_point, skip) = match &resolved {
            Some((slot, hash)) => (
                Point::Specific(*slot, hash.clone()),
                Some((*slot, hash.clone())),
            ),
            None => {
                let (fs, fh) = self.first_block_point_after_origin(&mut peer)?;
                (Point::Specific(fs, fh), None)
            }
        };
        let start_slot = start_point.slot_or_default();

        Ok(BlockStream {
            tip_slot: Some(tip_slot),
            resume_point: resolved,
            blocks: Box::new(N2nBlockIterator {
                peer,
                runtime: self.runtime.clone(),
                frontier_block_number,
                start_point,
                start_slot,
                tip_point,
                tip_slot,
                skip,
                started: false,
                reached_frontier: false,
                done: false,
            }),
        })
    }
}

struct N2nBlockIterator {
    peer: PeerClient,
    runtime: tokio::runtime::Handle,
    frontier_block_number: u64,
    start_point: Point,
    start_slot: u64,
    tip_point: Point,
    tip_slot: u64,
    skip: Option<(u64, Vec<u8>)>,
    started: bool,
    reached_frontier: bool,
    done: bool,
}

impl N2nBlockIterator {
    fn blockfetch_err(&self, e: impl std::fmt::Display) -> SourceError {
        SourceError::BlockFetch {
            start: self.start_slot,
            end: self.tip_slot,
            message: e.to_string(),
        }
    }
}

fn block_info(body: &[u8]) -> Result<(u64, Vec<u8>, u64), SourceError> {
    let block = MultiEraBlock::decode(body).map_err(|e| SourceError::HeaderDecode {
        slot: 0,
        message: e.to_string(),
    })?;
    Ok((block.slot(), block.hash().as_ref().to_vec(), block.number()))
}

fn header_info(header: &HeaderContent) -> Result<(u64, Vec<u8>, u64), SourceError> {
    let subtag = header.byron_prefix.map(|(t, _)| t);
    let h = MultiEraHeader::decode(header.variant, subtag, &header.cbor).map_err(|e| {
        SourceError::HeaderDecode {
            slot: 0,
            message: e.to_string(),
        }
    })?;
    Ok((h.slot(), h.hash().as_ref().to_vec(), h.number()))
}

impl Iterator for N2nBlockIterator {
    type Item = Result<RawBlock, SourceError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.reached_frontier {
            return None;
        }
        let runtime = self.runtime.clone();
        loop {
            if !self.started {
                self.started = true;
                match runtime.block_on(
                    self.peer
                        .blockfetch()
                        .request_range((self.start_point.clone(), self.tip_point.clone())),
                ) {
                    Ok(Some(())) => {}
                    Ok(None) => {
                        tracing::warn!(
                            start_slot = self.start_slot,
                            tip_slot = self.tip_slot,
                            "blockfetch request_range returned no blocks for a confirmed range; \
                             ending pass — a tip-reorg race under immutable_lag=0, or a node \
                             fault if it persists across passes"
                        );
                        self.reached_frontier = true;
                        return None;
                    }
                    Err(e) => {
                        self.done = true;
                        return Some(Err(self.blockfetch_err(e)));
                    }
                }
            }

            let body = match runtime.block_on(self.peer.blockfetch().recv_while_streaming()) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    self.reached_frontier = true;
                    return None;
                }
                Err(e) => {
                    self.done = true;
                    return Some(Err(self.blockfetch_err(e)));
                }
            };

            let (slot, hash, number) = match block_info(&body) {
                Ok(t) => t,
                Err(e) => {
                    self.done = true;
                    return Some(Err(e));
                }
            };

            if number > self.frontier_block_number {
                self.reached_frontier = true;
                return None;
            }

            if let Some((rs, rh)) = &self.skip {
                if slot == *rs && &hash == rh {
                    self.skip = None;
                    continue;
                }
            }

            return Some(Ok(RawBlock {
                slot,
                hash,
                bytes: body,
            }));
        }
    }
}

type RecordedResume = Vec<(u64, Vec<u8>)>;

#[derive(Default)]
pub struct FakeSource {
    pub blocks: Vec<RawBlock>,
    pub calls: std::cell::RefCell<Vec<RecordedResume>>,
}

impl BlockSource for FakeSource {
    fn stream_blocks(&self, candidates: &[(u64, Vec<u8>)]) -> Result<BlockStream<'_>, SourceError> {
        self.calls.borrow_mut().push(candidates.to_vec());
        let tip_slot = self.blocks.last().map(|b| b.slot);
        Ok(BlockStream {
            tip_slot,
            resume_point: candidates.first().cloned(),
            blocks: Box::new(self.blocks.clone().into_iter().map(Ok)),
        })
    }
}

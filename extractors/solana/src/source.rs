use std::cell::RefCell;

const MAX_DECODING_MESSAGE_SIZE: usize = 256 * 1024 * 1024;

pub mod pb {
    tonic::include_proto!("old_faithful");
}

#[derive(Debug, Clone)]
pub struct RawBlock {
    pub slot: u64,
    pub raw_txs: Vec<Vec<u8>>,
}

#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    #[error("stream blocks from slot {start_slot}: {message}")]
    Stream { start_slot: u64, message: String },
}

pub trait OldFaithfulSource {
    fn stream_blocks(
        &self,
        start_slot: u64,
        end_slot: Option<u64>,
    ) -> Result<Box<dyn Iterator<Item = Result<RawBlock, SourceError>> + '_>, SourceError>;
}

#[derive(Default)]
pub struct FakeSource {
    pub blocks: Vec<RawBlock>,
    pub calls: RefCell<Vec<(u64, Option<u64>)>>,
    pub ignore_window: bool,
}

impl OldFaithfulSource for FakeSource {
    fn stream_blocks(
        &self,
        start_slot: u64,
        end_slot: Option<u64>,
    ) -> Result<Box<dyn Iterator<Item = Result<RawBlock, SourceError>> + '_>, SourceError> {
        self.calls.borrow_mut().push((start_slot, end_slot));
        let ignore_window = self.ignore_window;
        Ok(Box::new(
            self.blocks
                .iter()
                .filter(move |block| {
                    ignore_window
                        || (block.slot >= start_slot
                            && end_slot.is_none_or(|end| block.slot <= end))
                })
                .cloned()
                .map(Ok),
        ))
    }
}

pub struct GrpcOldFaithfulSource {
    client: pb::old_faithful_client::OldFaithfulClient<tonic::transport::Channel>,
    runtime: tokio::runtime::Handle,
}

impl GrpcOldFaithfulSource {
    pub async fn connect(
        endpoint: &str,
        runtime: tokio::runtime::Handle,
    ) -> Result<Self, SourceError> {
        let client = pb::old_faithful_client::OldFaithfulClient::connect(endpoint.to_string())
            .await
            .map_err(|e| SourceError::Stream {
                start_slot: 0,
                message: format!("connect to {endpoint}: {e}"),
            })?
            .max_decoding_message_size(MAX_DECODING_MESSAGE_SIZE);
        Ok(Self { client, runtime })
    }
}

impl OldFaithfulSource for GrpcOldFaithfulSource {
    fn stream_blocks(
        &self,
        start_slot: u64,
        end_slot: Option<u64>,
    ) -> Result<Box<dyn Iterator<Item = Result<RawBlock, SourceError>> + '_>, SourceError> {
        let mut client = self.client.clone();
        let request = pb::StreamBlocksRequest {
            start_slot,
            end_slot,
            filter: None,
        };
        let streaming = self
            .runtime
            .block_on(client.stream_blocks(request))
            .map_err(|status| SourceError::Stream {
                start_slot,
                message: status.to_string(),
            })?
            .into_inner();
        Ok(Box::new(GrpcBlockIterator {
            streaming,
            runtime: self.runtime.clone(),
            start_slot,
            done: false,
        }))
    }
}

struct GrpcBlockIterator {
    streaming: tonic::codec::Streaming<pb::BlockResponse>,
    runtime: tokio::runtime::Handle,
    start_slot: u64,
    done: bool,
}

impl Iterator for GrpcBlockIterator {
    type Item = Result<RawBlock, SourceError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        match self.runtime.block_on(self.streaming.message()) {
            Ok(Some(block)) => Some(Ok(RawBlock {
                slot: block.slot,
                raw_txs: block
                    .transactions
                    .into_iter()
                    .map(|tx| tx.transaction)
                    .collect(),
            })),
            Ok(None) => {
                self.done = true;
                None
            }
            Err(status) => {
                self.done = true;
                Some(Err(SourceError::Stream {
                    start_slot: self.start_slot,
                    message: status.to_string(),
                }))
            }
        }
    }
}

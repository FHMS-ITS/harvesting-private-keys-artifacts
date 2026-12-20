use anyhow::Result;
use bitcoin::{Block, BlockHash, Transaction, Txid};
use std::ops::RangeInclusive;

pub trait BlockSource: Sync {
    fn tip_height(&self) -> Result<u32>;

    fn block_hashes(&self, heights: RangeInclusive<u32>) -> Result<Vec<BlockHash>>;

    fn fetch_block(&self, hash: &BlockHash) -> Result<Block>;

    fn fetch_tx(&self, txid: &Txid) -> Result<Transaction>;
}

impl BlockSource for crate::rpc::RpcClient {
    fn tip_height(&self) -> Result<u32> {
        crate::rpc::RpcClient::tip_height(self)
    }

    fn block_hashes(&self, heights: RangeInclusive<u32>) -> Result<Vec<BlockHash>> {
        crate::rpc::RpcClient::batch_blockhashes(self, heights)
    }

    fn fetch_block(&self, hash: &BlockHash) -> Result<Block> {
        crate::rpc::RpcClient::fetch_block(self, hash)
    }

    fn fetch_tx(&self, txid: &Txid) -> Result<Transaction> {
        crate::rpc::RpcClient::fetch_tx(self, txid)
    }
}

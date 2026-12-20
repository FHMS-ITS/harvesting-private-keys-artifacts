use std::collections::HashMap;

use alloy_primitives::{Address, BlockHash, Bytes};
use alloy_rpc_types_eth::{Block, BlockNumberOrTag};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RpcError {
    #[error("transport: {0}")]
    Transport(String),
    #[error("rpc error code {code}: {message}")]
    RpcError { code: i64, message: String },
    #[error("decode response: {0}")]
    Decode(String),
    #[error("rpc returned null for {method} (height/hash absent on this node?)")]
    NullResult { method: &'static str },
}

#[derive(Debug, Clone)]
pub struct EthClient {
    http: reqwest::Client,
    url: String,
}

impl EthClient {
    pub fn new(url: impl Into<String>) -> Result<Self, RpcError> {
        let http = reqwest::Client::builder()
            .user_agent("ethereum-extractor/0.1")
            .build()
            .map_err(|e| RpcError::Transport(e.to_string()))?;
        Ok(Self {
            http,
            url: url.into(),
        })
    }

    pub async fn get_block_by_number(
        &self,
        height: u64,
        full_txs: bool,
    ) -> Result<Option<Block>, RpcError> {
        let tag = BlockNumberOrTag::Number(height);
        let result: Option<Block> = self.call("eth_getBlockByNumber", (tag, full_txs)).await?;
        Ok(result)
    }

    pub async fn get_block_hash(&self, height: u64) -> Result<Option<BlockHash>, RpcError> {
        match self.get_block_by_number(height, false).await? {
            Some(block) => Ok(Some(block.header.hash)),
            None => Ok(None),
        }
    }

    pub async fn block_number(&self) -> Result<u64, RpcError> {
        let result: alloy_primitives::U256 = self
            .call::<(), _>("eth_blockNumber", ())
            .await?
            .ok_or(RpcError::NullResult {
                method: "eth_blockNumber",
            })?;
        Ok(result.to::<u64>())
    }

    pub async fn get_code_batch(
        &self,
        addresses: &[Address],
        block: u64,
    ) -> Result<HashMap<Address, Bytes>, RpcError> {
        if addresses.is_empty() {
            return Ok(HashMap::new());
        }
        let reqs: Vec<JsonRpcRequest<(Address, BlockNumberOrTag)>> = addresses
            .iter()
            .enumerate()
            .map(|(i, addr)| JsonRpcRequest {
                jsonrpc: "2.0",
                id: i as u64,
                method: "eth_getCode",
                params: (*addr, BlockNumberOrTag::Number(block)),
            })
            .collect();
        let body = serde_json::to_vec(&reqs).map_err(|e| RpcError::Decode(e.to_string()))?;
        let resp = self
            .http
            .post(&self.url)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| RpcError::Transport(e.to_string()))?;
        let raw = resp
            .bytes()
            .await
            .map_err(|e| RpcError::Transport(e.to_string()))?;
        parse_code_batch(&raw, addresses)
    }

    async fn call<P, R>(&self, method: &'static str, params: P) -> Result<Option<R>, RpcError>
    where
        P: Serialize,
        R: DeserializeOwned,
    {
        let req = JsonRpcRequest {
            jsonrpc: "2.0",
            id: 1,
            method,
            params,
        };
        let body = serde_json::to_vec(&req).map_err(|e| RpcError::Decode(e.to_string()))?;
        let resp = self
            .http
            .post(&self.url)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| RpcError::Transport(e.to_string()))?;
        let raw = resp
            .bytes()
            .await
            .map_err(|e| RpcError::Transport(e.to_string()))?;
        let parsed: JsonRpcResponse<R> = serde_json::from_slice(&raw).map_err(|e| {
            RpcError::Decode(format!("{e}: body={}", String::from_utf8_lossy(&raw)))
        })?;
        if let Some(err) = parsed.error {
            return Err(RpcError::RpcError {
                code: err.code,
                message: err.message,
            });
        }
        Ok(parsed.result)
    }
}

#[derive(Debug, Serialize)]
struct JsonRpcRequest<P> {
    jsonrpc: &'static str,
    id: u64,
    method: &'static str,
    params: P,
}

#[derive(Debug, Deserialize)]
struct JsonRpcResponse<R> {
    #[serde(default)]
    id: u64,
    #[serde(default = "none")]
    result: Option<R>,
    #[serde(default)]
    error: Option<JsonRpcError>,
}

fn parse_code_batch(
    raw: &[u8],
    addresses: &[Address],
) -> Result<HashMap<Address, Bytes>, RpcError> {
    let parsed: Vec<JsonRpcResponse<Bytes>> = serde_json::from_slice(raw)
        .map_err(|e| RpcError::Decode(format!("{e}: body={}", String::from_utf8_lossy(raw))))?;
    let mut map = HashMap::with_capacity(addresses.len());
    for r in parsed {
        let Some(addr) = addresses.get(r.id as usize) else {
            continue;
        };
        if let Some(code) = r.result {
            map.insert(*addr, code);
        }
    }
    Ok(map)
}

fn none<T>() -> Option<T> {
    None
}

#[derive(Debug, Deserialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Address, B256};

    #[test]
    fn parse_code_batch_maps_by_id_and_omits_errors() {
        let a0 = Address::repeat_byte(0x11);
        let a1 = Address::repeat_byte(0x22);
        let a2 = Address::repeat_byte(0x33);
        let addresses = [a0, a1, a2];
        let body = br#"[
          {"jsonrpc":"2.0","id":2,"result":"0x"},
          {"jsonrpc":"2.0","id":0,"result":"0xef0100aabbccddeeff00112233445566778899aabbcc"},
          {"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"boom"}}
        ]"#;
        let map = parse_code_batch(body, &addresses).expect("parse batch");
        assert_eq!(map.len(), 2, "the errored id must be omitted");
        assert_eq!(
            map.get(&a2).map(|b| b.len()),
            Some(0),
            "'0x' decodes to an empty (present) code, not omitted",
        );
        assert!(map.contains_key(&a0), "id 0 code present and mapped to a0");
        assert!(!map.contains_key(&a1), "errored id 1 omitted → unavailable");
    }

    #[test]
    fn rpc_error_response_is_surfaced() {
        let body =
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}"#;
        let resp: JsonRpcResponse<B256> = serde_json::from_slice(body).expect("decode");
        match resp.error {
            Some(err) => {
                assert_eq!(err.code, -32601);
                assert_eq!(err.message, "method not found");
            }
            None => panic!("error not parsed"),
        }
        assert!(resp.result.is_none());
    }

    #[test]
    fn rpc_success_response_decodes_b256() {
        let body = br#"{"jsonrpc":"2.0","id":1,"result":"0xab12cd34000000000000000000000000000000000000000000000000000000ef"}"#;
        let resp: JsonRpcResponse<B256> = serde_json::from_slice(body).expect("decode");
        assert!(resp.error.is_none());
        let got = resp.result.expect("result");
        let mut expected = [0u8; 32];
        expected[0] = 0xab;
        expected[1] = 0x12;
        expected[2] = 0xcd;
        expected[3] = 0x34;
        expected[31] = 0xef;
        assert_eq!(got.as_slice(), expected);
    }

    #[test]
    fn rpc_null_block_decodes_to_none() {
        let body = br#"{"jsonrpc":"2.0","id":1,"result":null}"#;
        let resp: JsonRpcResponse<B256> = serde_json::from_slice(body).expect("decode");
        assert!(resp.error.is_none());
        assert!(resp.result.is_none());
    }
}

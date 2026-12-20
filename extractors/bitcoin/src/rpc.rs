use anyhow::{anyhow, Context, Result};
use bitcoin::consensus::Decodable;
use bitcoin::{Block, BlockHash, Transaction, Txid};
use reqwest::blocking::Client;
use serde_json::{json, Value};
use std::io::Cursor;
use std::str::FromStr;
use std::time::Duration;
use tracing::warn;

const RPC_MAX_ATTEMPTS: u32 = 7;

fn rpc_backoff(attempt: u32) -> Duration {
    Duration::from_millis(25u64 << attempt.saturating_sub(1).min(20))
}

fn is_transient_status(status: Option<u16>) -> bool {
    match status {
        None => true,
        Some(s) => s == 502 || s == 503 || s == 504,
    }
}

enum RpcError {
    Transient(anyhow::Error),
    Terminal(anyhow::Error),
}

fn retry_transient<T>(
    mut op: impl FnMut() -> std::result::Result<T, RpcError>,
    backoff: impl Fn(u32) -> Duration,
    max_attempts: u32,
    label: &str,
) -> Result<T> {
    let mut attempt = 1u32;
    loop {
        match op() {
            Ok(value) => return Ok(value),
            Err(RpcError::Terminal(e)) => return Err(e),
            Err(RpcError::Transient(e)) => {
                if attempt >= max_attempts {
                    return Err(e.context(format!(
                        "{label}: transient failure persisted after {attempt} attempts"
                    )));
                }
                let delay = backoff(attempt);
                warn!(
                    attempt,
                    delay_ms = delay.as_millis() as u64,
                    error = %e,
                    "transient {label} failure — retrying",
                );
                std::thread::sleep(delay);
                attempt += 1;
            }
        }
    }
}

pub struct RpcClient {
    url: String,
    rest_base: String,
    client: Client,
}

impl RpcClient {
    pub fn new(url: &str) -> Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(600))
            .pool_max_idle_per_host(256)
            .build()?;
        let rest_base = strip_userinfo(url);
        Ok(Self {
            url: url.to_string(),
            rest_base,
            client,
        })
    }

    fn send_with_retry(
        &self,
        label: &str,
        build: impl Fn() -> reqwest::blocking::RequestBuilder,
    ) -> Result<reqwest::blocking::Response> {
        retry_transient(
            || match build().send() {
                Ok(resp) => {
                    let code = resp.status().as_u16();
                    if is_transient_status(Some(code)) {
                        Err(RpcError::Transient(anyhow!("{label} HTTP {code}")))
                    } else {
                        Ok(resp)
                    }
                }
                Err(e) => {
                    let msg = anyhow!("{label}: {e}");
                    if is_transient_status(e.status().map(|s| s.as_u16())) {
                        Err(RpcError::Transient(msg))
                    } else {
                        Err(RpcError::Terminal(msg))
                    }
                }
            },
            rpc_backoff,
            RPC_MAX_ATTEMPTS,
            label,
        )
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value> {
        let body = json!({"jsonrpc":"2.0","id":0,"method":method,"params":params});
        let label = format!("RPC {method}");
        let resp = self.send_with_retry(&label, || self.client.post(&self.url).json(&body))?;
        let status = resp.status();
        let payload: Value = resp
            .json()
            .with_context(|| format!("RPC {method} json parse"))?;
        if !status.is_success() {
            return Err(anyhow!("RPC {method} HTTP {status}: {payload}"));
        }
        if let Some(err) = payload.get("error").filter(|v| !v.is_null()) {
            return Err(anyhow!("RPC {method} error: {err}"));
        }
        Ok(payload["result"].clone())
    }

    pub fn tip_height(&self) -> Result<u32> {
        let info = self.call("getblockchaininfo", json!([]))?;
        Ok(info["blocks"]
            .as_u64()
            .ok_or_else(|| anyhow!("blocks missing"))? as u32)
    }

    pub fn batch_blockhashes(
        &self,
        heights: std::ops::RangeInclusive<u32>,
    ) -> Result<Vec<BlockHash>> {
        const CHUNK: usize = 50_000;
        let start = *heights.start();
        let end = *heights.end();
        let total = (end - start + 1) as usize;
        let mut out = Vec::with_capacity(total);
        let mut cur = start;
        while cur <= end {
            let chunk_end = (cur as u64 + CHUNK as u64 - 1).min(end as u64) as u32;
            let batch: Vec<Value> = (cur..=chunk_end)
                .map(|h| json!({"jsonrpc":"2.0","id":h,"method":"getblockhash","params":[h]}))
                .collect();
            let resp = self.send_with_retry("batch getblockhash", || {
                self.client.post(&self.url).json(&batch)
            })?;
            let status = resp.status();
            let body: Vec<Value> = resp
                .json()
                .with_context(|| format!("batch RPC http {status}"))?;
            if body.len() != (chunk_end - cur + 1) as usize {
                return Err(anyhow!(
                    "batch getblockhash: wanted {} results, got {}",
                    chunk_end - cur + 1,
                    body.len()
                ));
            }
            let mut sorted = parse_batch_getblockhash(body)?;
            sorted.sort_by_key(|(h, _)| *h);
            for (_, h) in sorted {
                out.push(BlockHash::from_str(&h).map_err(|e| anyhow!("parse hash {h}: {e}"))?);
            }
            cur = chunk_end + 1;
        }
        Ok(out)
    }

    pub fn fetch_block(&self, hash: &BlockHash) -> Result<Block> {
        let url = format!("{}/rest/block/{}.bin", self.rest_base, hash);
        let bytes = self.get_bytes(&url)?;
        let mut cur = Cursor::new(&bytes[..]);
        Block::consensus_decode(&mut cur).map_err(|e| anyhow!("deserialize block {hash}: {e}"))
    }

    pub fn fetch_tx(&self, txid: &Txid) -> Result<Transaction> {
        let url = format!("{}/rest/tx/{}.bin", self.rest_base, txid);
        let bytes = self.get_bytes(&url)?;
        let mut cur = Cursor::new(&bytes[..]);
        Transaction::consensus_decode(&mut cur).map_err(|e| anyhow!("deserialize tx {txid}: {e}"))
    }

    fn get_bytes(&self, url: &str) -> Result<Vec<u8>> {
        let resp = self.send_with_retry(&format!("GET {url}"), || self.client.get(url))?;
        resp.error_for_status()
            .with_context(|| format!("GET {url}"))?
            .bytes()
            .map(|b| b.to_vec())
            .with_context(|| format!("GET {url} body"))
    }
}

fn strip_userinfo(url: &str) -> String {
    if let Some((scheme, rest)) = url.split_once("://") {
        if let Some((_user, hostpart)) = rest.split_once('@') {
            return format!("{scheme}://{hostpart}");
        }
    }
    url.to_string()
}

fn parse_batch_getblockhash(body: Vec<Value>) -> Result<Vec<(u32, String)>> {
    body.into_iter()
        .map(|v| {
            let id = v.get("id").and_then(|x| x.as_u64()).ok_or_else(|| {
                anyhow!("batch getblockhash response missing or non-numeric id: {v}")
            })? as u32;
            if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
                return Err(anyhow!("batch getblockhash[{id}] error: {err}"));
            }
            let hash = v["result"]
                .as_str()
                .ok_or_else(|| anyhow!("batch getblockhash[{id}] missing result"))?
                .to_string();
            Ok((id, hash))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn retry_transient_retries_then_succeeds() {
        let calls = Cell::new(0u32);
        let out = retry_transient(
            || {
                let n = calls.get() + 1;
                calls.set(n);
                if n < 3 {
                    Err(RpcError::Transient(anyhow!(
                        "connection reset (attempt {n})"
                    )))
                } else {
                    Ok(n)
                }
            },
            |_| Duration::ZERO,
            7,
            "test op",
        )
        .expect("should succeed once the transient failures clear");
        assert_eq!(out, 3);
        assert_eq!(calls.get(), 3, "should retry twice before the success");
    }

    #[test]
    fn retry_transient_gives_up_loud_after_max_attempts() {
        let calls = Cell::new(0u32);
        let err = retry_transient::<()>(
            || {
                calls.set(calls.get() + 1);
                Err(RpcError::Transient(anyhow!("node still down")))
            },
            |_| Duration::ZERO,
            4,
            "test op",
        )
        .expect_err("a sustained outage must surface, not loop forever");
        assert_eq!(calls.get(), 4, "should attempt exactly max_attempts times");
        let msg = err.to_string();
        assert!(
            msg.contains("after 4 attempts"),
            "give-up error must report the attempt count; got: {msg}"
        );
    }

    #[test]
    fn retry_transient_does_not_retry_terminal() {
        let calls = Cell::new(0u32);
        let err = retry_transient::<()>(
            || {
                calls.set(calls.get() + 1);
                Err(RpcError::Terminal(anyhow!("block height out of range")))
            },
            |_| Duration::ZERO,
            7,
            "test op",
        )
        .expect_err("a terminal error must propagate");
        assert_eq!(calls.get(), 1, "a terminal error must not be retried");
        assert!(
            err.to_string().contains("out of range"),
            "terminal error must propagate its message; got: {err}"
        );
    }

    #[test]
    fn connection_timeout_and_gateway_statuses_are_transient() {
        assert!(
            is_transient_status(None),
            "a statusless timeout/connection error must be retried"
        );
        for s in [502u16, 503, 504] {
            assert!(is_transient_status(Some(s)), "HTTP {s} must be transient");
        }
        for s in [200u16, 400, 401, 404, 500] {
            assert!(!is_transient_status(Some(s)), "HTTP {s} must be terminal");
        }
    }

    #[test]
    fn batch_getblockhash_missing_id_errors() {
        let body = vec![
            json!({"jsonrpc":"2.0","id":100,"result":"ab"}),
            json!({"jsonrpc":"2.0",            "result":"cd"}),
        ];
        let err = parse_batch_getblockhash(body).unwrap_err().to_string();
        assert!(
            err.contains("id"),
            "error message must mention `id`; got: {err}"
        );
    }

    #[test]
    fn batch_getblockhash_non_numeric_id_errors() {
        let body = vec![json!({"jsonrpc":"2.0","id":"not_a_number","result":"ab"})];
        let err = parse_batch_getblockhash(body).unwrap_err().to_string();
        assert!(err.contains("id"), "got: {err}");
    }

    #[test]
    fn batch_getblockhash_propagates_rpc_error() {
        let body = vec![json!({
            "jsonrpc": "2.0",
            "id": 42,
            "error": {"code": -1, "message": "block height out of range"},
        })];
        let err = parse_batch_getblockhash(body).unwrap_err().to_string();
        assert!(
            err.contains("42") && err.contains("out of range"),
            "got: {err}"
        );
    }

    #[test]
    fn batch_getblockhash_happy_path() {
        let body = vec![
            json!({"jsonrpc":"2.0","id":100,"result":"aa"}),
            json!({"jsonrpc":"2.0","id":101,"result":"bb"}),
        ];
        let got = parse_batch_getblockhash(body).unwrap();
        assert_eq!(got, vec![(100, "aa".into()), (101, "bb".into())]);
    }

    #[test]
    fn strip_userinfo_round_trip() {
        assert_eq!(
            strip_userinfo("http://localhost:8332"),
            "http://localhost:8332"
        );
        assert_eq!(
            strip_userinfo("http://user:pass@host:8332"),
            "http://host:8332"
        );
        assert_eq!(strip_userinfo("https://h:8332/path"), "https://h:8332/path");
    }

    #[test]
    fn call_retries_dropped_connection() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = accepts.clone();
        let server = std::thread::spawn(move || {
            let (s1, _) = listener.accept().expect("first accept");
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            drop(s1);
            let (mut s2, _) = listener.accept().expect("second accept");
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 1024];
            let _ = s2.read(&mut buf);
            let body = br#"{"jsonrpc":"2.0","id":0,"result":{"blocks":42},"error":null}"#;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            s2.write_all(head.as_bytes()).unwrap();
            s2.write_all(body).unwrap();
            s2.flush().unwrap();
        });

        let client = RpcClient::new(&format!("http://127.0.0.1:{port}")).unwrap();
        let height = client
            .tip_height()
            .expect("must retry the dropped connection and return the tip");
        assert_eq!(height, 42);
        server.join().unwrap();
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            2,
            "should have retried once (two connections total)"
        );
    }

    #[test]
    fn call_does_not_retry_jsonrpc_error() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = accepts.clone();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("accept");
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let body = br#"{"jsonrpc":"2.0","id":0,"result":null,"error":{"code":-8,"message":"block height out of range"}}"#;
            let head = format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            s.write_all(head.as_bytes()).unwrap();
            s.write_all(body).unwrap();
            s.flush().unwrap();
        });

        let client = RpcClient::new(&format!("http://127.0.0.1:{port}")).unwrap();
        let err = client
            .tip_height()
            .expect_err("a JSON-RPC error must surface, not be retried");
        server.join().unwrap();
        assert!(
            err.to_string().contains("out of range"),
            "error must carry the server message; got: {err}"
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "a terminal 500 must not be retried"
        );
    }
}

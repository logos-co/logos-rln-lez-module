use std::time::Duration;

use base64::Engine as _;

use crate::wallet;

const REQUEST: &str = r#"{"jsonrpc":"2.0","id":1,"method":"getFeeState","params":[]}"#;
const HEAD_REQUEST: &str = r#"{"jsonrpc":"2.0","id":1,"method":"getLastBlockId","params":[]}"#;

#[cfg(not(test))]
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(test)]
const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);

#[cfg(not(test))]
const IO_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(test)]
const IO_TIMEOUT: Duration = Duration::from_secs(2);

const MAX_REPLY: u64 = 1024 * 1024;

const MAX_BLOCK_REPLY: u64 = 8 * 1024 * 1024;

const BLOCK_TIMESTAMP_OFFSET: usize = 8 + 32 + 32;
const BLOCK_HEADER_SIZE: usize = BLOCK_TIMESTAMP_OFFSET + 8;

pub(crate) fn get_fee_state() -> String {
    fee_quote()
        .map(|quote| quote.to_string())
        .unwrap_or_default()
}

pub(crate) fn fee_quote() -> Option<serde_json::Value> {
    let Some(sequencer) = wallet::sequencer_addr() else {
        eprintln!("get_fee_state: no sequencer configured yet");
        return None;
    };
    match fetch_quote(&sequencer) {
        Ok(quote) => Some(quote),
        Err(e) => {
            eprintln!("get_fee_state: {sequencer}: {e}");
            None
        }
    }
}

#[cfg(test)]
pub(crate) fn fetch(sequencer: &str) -> Result<String, String> {
    fetch_quote(sequencer).map(|quote| quote.to_string())
}

fn fetch_quote(sequencer: &str) -> Result<serde_json::Value, String> {
    result_object(&post(sequencer, REQUEST)?)
}

pub(crate) fn chain_head() -> Option<u64> {
    let sequencer = wallet::sequencer_addr()?;
    rpc_result(&sequencer, HEAD_REQUEST, MAX_REPLY)
        .ok()?
        .as_u64()
}

pub(crate) fn head_block_timestamp_ms() -> Option<u64> {
    let Some(sequencer) = wallet::sequencer_addr() else {
        eprintln!("head_block_timestamp_ms: no sequencer configured yet");
        return None;
    };
    match fetch_head_timestamp(&sequencer) {
        Ok(timestamp) => Some(timestamp),
        Err(e) => {
            eprintln!("head_block_timestamp_ms: {sequencer}: {e}");
            None
        }
    }
}

pub(crate) fn fetch_head_timestamp(sequencer: &str) -> Result<u64, String> {
    let head = rpc_result(sequencer, HEAD_REQUEST, MAX_REPLY)?
        .as_u64()
        .ok_or_else(|| "getLastBlockId reply is not a block number".to_owned())?;
    let body = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "getBlock", "params": [head]
    })
    .to_string();
    let result = rpc_result(sequencer, &body, MAX_BLOCK_REPLY)?;
    decode_block_timestamp(head, &result)
}

fn decode_block_timestamp(head: u64, result: &serde_json::Value) -> Result<u64, String> {
    if result.is_null() {
        return Err(format!("block {head} is missing"));
    }
    let encoded = result
        .as_str()
        .ok_or_else(|| "getBlock reply is not a base64 block".to_owned())?;
    let block = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|e| format!("getBlock reply is not base64: {e}"))?;
    block_header_timestamp(&block).ok_or_else(|| format!("block {head} carries no timestamp"))
}

fn block_header_timestamp(block: &[u8]) -> Option<u64> {
    let field = block.get(BLOCK_TIMESTAMP_OFFSET..BLOCK_HEADER_SIZE)?;
    let timestamp = u64::from_le_bytes(field.try_into().ok()?);
    (timestamp != 0).then_some(timestamp)
}

pub(crate) fn tx_included(tx_hash: &str) -> Option<bool> {
    let sequencer = wallet::sequencer_addr()?;
    let body = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "getTransaction", "params": [tx_hash]
    })
    .to_string();
    match rpc_result(&sequencer, &body, MAX_REPLY) {
        Ok(result) => Some(!result.is_null()),
        Err(e) => {
            eprintln!("tx_included: {sequencer}: {e}");
            None
        }
    }
}

fn post_capped(url: &str, body: &str, cap: u64) -> Result<String, String> {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(format!("not an http(s) sequencer: '{url}'"));
    }
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(CONNECT_TIMEOUT)
        .timeout_read(IO_TIMEOUT)
        .timeout_write(IO_TIMEOUT)
        .build();
    let reply = agent
        .post(url)
        .set("Content-Type", "application/json")
        .send_string(body)
        .map_err(|e| e.to_string())?;
    let mut text = String::new();
    std::io::Read::read_to_string(
        &mut std::io::Read::take(reply.into_reader(), cap),
        &mut text,
    )
    .map_err(|e| format!("read: {e}"))?;
    Ok(text)
}

fn post(url: &str, body: &str) -> Result<String, String> {
    post_capped(url, body, MAX_REPLY)
}

fn rpc_result(url: &str, body: &str, cap: u64) -> Result<serde_json::Value, String> {
    parse_rpc_result(&post_capped(url, body, cap)?)
}

fn parse_rpc_result(body: &str) -> Result<serde_json::Value, String> {
    let mut reply: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("reply parse: {e}"))?;
    if let Some(error) = reply.get("error") {
        return Err(format!("RPC error {error}"));
    }
    reply
        .get_mut("result")
        .map(serde_json::Value::take)
        .ok_or_else(|| "reply carries no result".to_owned())
}

#[cfg(test)]
fn result_of(body: &str) -> Result<String, String> {
    result_object(body).map(|result| result.to_string())
}

fn result_object(body: &str) -> Result<serde_json::Value, String> {
    let mut reply: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("reply parse: {e}"))?;
    if let Some(error) = reply.get("error") {
        return Err(format!("RPC error {error}"));
    }
    match reply.get_mut("result") {
        Some(result) if result.is_object() => Ok(result.take()),
        _ => Err("reply carries no result object".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{ErrorKind, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::time::Instant;

    const QUOTE: &str = r#"{"height":15082,"base_fee_exec":8,"base_fee_stor":8,"next_base_fee_exec_floor":8,"next_base_fee_exec_ceiling":9,"next_base_fee_stor_floor":8,"next_base_fee_stor_ceiling":9,"max_gas_exec":10000000,"max_gas_stor":1000000}"#;

    const ACCEPT_TIMEOUT: Duration = Duration::from_secs(2);
    const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(2);

    fn loopback_available() -> bool {
        static AVAILABLE: OnceLock<bool> = OnceLock::new();
        *AVAILABLE.get_or_init(|| {
            let listener = match TcpListener::bind("127.0.0.1:0") {
                Ok(l) => l,
                Err(e) if e.kind() == ErrorKind::PermissionDenied => return false,
                Err(e) => panic!("loopback probe bind failed: {e}"),
            };
            let addr = listener.local_addr().unwrap();
            match TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
                Ok(_stream) => true,
                Err(e) if e.kind() == ErrorKind::PermissionDenied => false,
                Err(e) => panic!("loopback probe connect failed: {e}"),
            }
        })
    }

    fn bind_loopback() -> Option<TcpListener> {
        if !loopback_available() {
            return None;
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        Some(listener)
    }

    fn accept_within(
        listener: &TcpListener,
        stop: &AtomicBool,
        timeout: Duration,
    ) -> Option<TcpStream> {
        let deadline = Instant::now() + timeout;
        loop {
            match listener.accept() {
                Ok((conn, _)) => {
                    conn.set_nonblocking(false).unwrap();
                    conn.set_read_timeout(Some(SOCKET_IO_TIMEOUT)).unwrap();
                    conn.set_write_timeout(Some(SOCKET_IO_TIMEOUT)).unwrap();
                    return Some(conn);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    if stop.load(Ordering::Relaxed) || Instant::now() >= deadline {
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("accept failed: {e}"),
            }
        }
    }

    fn ok_reply(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn read_request(conn: &mut TcpStream) -> String {
        let mut raw = Vec::new();
        let mut chunk = [0u8; 1024];
        let header_end = loop {
            if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break at + 4;
            }
            let n = conn.read(&mut chunk).unwrap();
            assert!(n > 0, "client closed before sending the headers");
            raw.extend_from_slice(&chunk[..n]);
        };
        let headers = String::from_utf8_lossy(&raw[..header_end]).to_ascii_lowercase();
        let length: usize = headers
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .expect("content-length header")
            .trim()
            .parse()
            .unwrap();
        while raw.len() < header_end + length {
            let n = conn.read(&mut chunk).unwrap();
            assert!(n > 0, "client closed before sending the whole body");
            raw.extend_from_slice(&chunk[..n]);
        }
        String::from_utf8(raw).unwrap()
    }

    #[test]
    fn only_http_and_https_sequencers_are_asked() {
        assert!(post("ftp://seq.local/", REQUEST)
            .unwrap_err()
            .contains("not an http(s)"));
        assert!(post("209.38.241.182:3140", REQUEST).is_err());
    }

    #[test]
    fn a_quote_passes_through_with_every_field() {
        let rpc = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{QUOTE}}}"#);
        let out = result_of(&rpc).unwrap();
        let got: serde_json::Value = serde_json::from_str(&out).unwrap();
        let want: serde_json::Value = serde_json::from_str(QUOTE).unwrap();
        assert_eq!(got, want);
        assert!(!out.contains(' '), "compact JSON: {out}");
    }

    #[test]
    fn rpc_errors_and_non_objects_are_refused() {
        let missing =
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}}"#;
        assert!(result_of(missing).is_err());
        assert!(result_of(r#"{"jsonrpc":"2.0","id":1,"result":8}"#).is_err());
        assert!(result_of("garbage").is_err());
        assert!(parse_rpc_result(missing).is_err());
        assert!(parse_rpc_result(r#"{"jsonrpc":"2.0","id":1}"#).is_err());
        assert!(parse_rpc_result("garbage").is_err());
        assert_eq!(
            parse_rpc_result(r#"{"jsonrpc":"2.0","id":1,"result":41}"#).unwrap(),
            serde_json::json!(41)
        );
    }

    #[test]
    fn accept_within_bounds_wait_when_no_client_connects() {
        let listener = match TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => return,
            Err(e) => panic!("bind failed: {e}"),
        };
        listener.set_nonblocking(true).unwrap();
        let stop = AtomicBool::new(false);
        let start = Instant::now();
        assert!(accept_within(&listener, &stop, Duration::from_millis(50)).is_none());
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "bounded accept must return promptly without hanging"
        );
    }

    #[test]
    fn a_non_200_reply_is_an_error() {
        let Some(listener) = bind_loopback() else {
            return;
        };
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            let Some(mut conn) = accept_within(&listener, &stop_srv, ACCEPT_TIMEOUT) else {
                return false;
            };
            let mut chunk = [0u8; 4096];
            let _ = conn.read(&mut chunk).unwrap();
            conn.write_all(b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n")
                .unwrap();
            true
        });
        let err = fetch(&format!("http://127.0.0.1:{port}/")).unwrap_err();
        stop.store(true, Ordering::Relaxed);
        assert!(server.join().unwrap(), "mock server accepted the request");
        assert!(err.contains("503"), "expected 503 error, got: {err}");
    }

    #[test]
    fn a_round_trip_against_a_local_server() {
        let Some(listener) = bind_loopback() else {
            return;
        };
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            let mut conn = accept_within(&listener, &stop_srv, ACCEPT_TIMEOUT)
                .expect("client connected within timeout");
            let request = read_request(&mut conn);
            let rpc = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{QUOTE}}}"#);
            conn.write_all(&ok_reply(&rpc)).unwrap();
            request
        });
        let out = fetch(&format!("http://127.0.0.1:{port}/")).unwrap();
        stop.store(true, Ordering::Relaxed);
        let request = server.join().unwrap();
        assert!(request.starts_with("POST / HTTP/1.1\r\n"), "{request}");
        assert!(request.ends_with(REQUEST), "{request}");
        assert!(out.contains(r#""next_base_fee_exec_ceiling":9"#), "{out}");
    }

    #[test]
    fn nothing_listening_is_an_error_not_a_hang() {
        let Some(listener) = bind_loopback() else {
            return;
        };
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        assert!(fetch(&format!("http://127.0.0.1:{port}/")).is_err());
    }

    fn borsh_block(timestamp: u64) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(&7u64.to_le_bytes());
        raw.extend_from_slice(&[0x11; 32]);
        raw.extend_from_slice(&[0x22; 32]);
        raw.extend_from_slice(&timestamp.to_le_bytes());
        raw.extend_from_slice(&[0; 9]);
        raw
    }

    #[test]
    fn the_timestamp_is_the_last_header_field() {
        let block = borsh_block(1_700_000_000_123);
        assert_eq!(block_header_timestamp(&block), Some(1_700_000_000_123));
        assert_eq!(BLOCK_HEADER_SIZE, 80);
        assert_eq!(
            block_header_timestamp(&block[..79]),
            None,
            "shorter than a header"
        );
        assert_eq!(
            block_header_timestamp(&borsh_block(0)),
            None,
            "a zero timestamp is no time"
        );
    }

    #[test]
    fn decode_block_timestamp_handles_valid_missing_and_malformed_results() {
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(borsh_block(1_700_000_000_123));
        assert_eq!(
            decode_block_timestamp(41, &serde_json::json!(encoded)).unwrap(),
            1_700_000_000_123
        );
        for bad in [
            serde_json::Value::Null,
            serde_json::json!("not base64!"),
            serde_json::json!({"header": {}}),
            serde_json::json!(base64::engine::general_purpose::STANDARD.encode(borsh_block(0))),
            serde_json::json!(base64::engine::general_purpose::STANDARD.encode([0u8; 79])),
        ] {
            assert!(decode_block_timestamp(3, &bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_head_timestamp_is_read_in_two_calls() {
        let Some(listener) = bind_loopback() else {
            return;
        };
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            let mut conn = accept_within(&listener, &stop_srv, ACCEPT_TIMEOUT)
                .expect("first client connected");
            let first = read_request(&mut conn);
            assert!(first.ends_with(HEAD_REQUEST), "{first}");
            conn.write_all(&ok_reply(r#"{"jsonrpc":"2.0","id":1,"result":41}"#))
                .unwrap();
            drop(conn);
            let mut conn = accept_within(&listener, &stop_srv, ACCEPT_TIMEOUT)
                .expect("second client connected");
            let second = read_request(&mut conn);
            assert!(second.contains(r#""method":"getBlock""#), "{second}");
            assert!(second.contains(r#""params":[41]"#), "{second}");
            let encoded =
                base64::engine::general_purpose::STANDARD.encode(borsh_block(1_700_000_000_123));
            conn.write_all(&ok_reply(&format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":"{encoded}"}}"#
            )))
            .unwrap();
        });
        let timestamp = fetch_head_timestamp(&format!("http://127.0.0.1:{port}/")).unwrap();
        stop.store(true, Ordering::Relaxed);
        server.join().unwrap();
        assert_eq!(timestamp, 1_700_000_000_123);
    }

    #[test]
    fn a_missing_or_malformed_block_is_no_time() {
        for result in [r#"null"#, r#""not base64!""#, r#"{"header":{}}"#] {
            let Some(listener) = bind_loopback() else {
                return;
            };
            let port = listener.local_addr().unwrap().port();
            let reply = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#);
            let stop = Arc::new(AtomicBool::new(false));
            let stop_srv = Arc::clone(&stop);
            let server = std::thread::spawn(move || {
                let Some(mut conn) = accept_within(&listener, &stop_srv, ACCEPT_TIMEOUT) else {
                    return false;
                };
                read_request(&mut conn);
                conn.write_all(&ok_reply(r#"{"jsonrpc":"2.0","id":1,"result":3}"#))
                    .unwrap();
                drop(conn);
                let Some(mut conn) = accept_within(&listener, &stop_srv, ACCEPT_TIMEOUT) else {
                    return false;
                };
                read_request(&mut conn);
                conn.write_all(&ok_reply(&reply)).unwrap();
                true
            });
            assert!(
                fetch_head_timestamp(&format!("http://127.0.0.1:{port}/")).is_err(),
                "{result}"
            );
            stop.store(true, Ordering::Relaxed);
            assert!(
                server.join().unwrap(),
                "mock server served both requests for {result}"
            );
        }
    }
}

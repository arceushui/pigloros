//! The recording proxy between a client and a Gateway.
//!
//! It passes each request and its answer on unchanged but for the headers of one connection,
//! and writes the transcript the offline checker judges. It serves one exchange at a time,
//! so the order of the transcript is the order in which
//! requests reached the Gateway and answers left it.

use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write as _},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard, PoisonError,
    },
    thread,
    time::Duration,
};

use piglor_gateway::mode_profile::GatewayModeProfileIdV1;
use serde_json::{json, Value};

use super::{
    answers::{Reply, Stub, ACTOR},
    stand_in_client, Host, TestResult, Web,
};

const MAX_BODY_BYTES: u64 = 8 * 1024 * 1024;
const MAX_HEAD_BYTES: u64 = 64 * 1024;
const MAX_EXCHANGES: usize = 4096;
/// Headers that describe one connection, as `pos web` lists them.
const CONNECTION_HEADERS: [&str; 10] = [
    "connection",
    "expect",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Keep the file `name` of a client run for the client reports.
pub(super) fn keep_for_report(name: &str, contents: &[u8]) -> TestResult {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join("client-transcripts");
    fs::create_dir_all(&folder)?;
    fs::write(folder.join(name), contents)?;
    Ok(())
}

/// Who the proxy talks to.
#[derive(Clone, Copy)]
pub(super) enum Peer {
    RealGateway,
    StandIn,
}

#[derive(Default)]
struct Record {
    exchanges: Vec<Value>,
    truncated: bool,
    /// The method and target whose next answer is withheld.
    drop_next: Option<(String, String)>,
}

/// A running recording proxy on loopback.
pub(super) struct Proxy {
    pub(super) address: SocketAddr,
    peer: Peer,
    record: Arc<Mutex<Record>>,
    closed: Arc<AtomicBool>,
}

/// One request or answer, its body without any transfer framing.
struct Message {
    start: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Proxy {
    pub(super) fn start(gateway: SocketAddr, peer: Peer) -> TestResult<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let address = listener.local_addr()?;
        let record = Arc::new(Mutex::new(Record::default()));
        let closed = Arc::new(AtomicBool::new(false));
        let (recording, closing) = (Arc::clone(&record), Arc::clone(&closed));
        thread::spawn(move || {
            for client in listener.incoming().map_while(Result::ok) {
                if closing.load(Ordering::SeqCst) {
                    break;
                }
                // A connection that fails is seen by the client as a call with no answer.
                drop(exchange(&client, gateway, &recording));
            }
        });
        Ok(Self {
            address,
            peer,
            record,
            closed,
        })
    }

    /// Forward the next `method target`, and withhold its answer from the client.
    pub(super) fn drop_answer(&self, method: &str, target: &str) {
        locked(&self.record).drop_next = Some((method.to_owned(), target.to_owned()));
    }

    /// The transcript of the exchanges so far.
    pub(super) fn transcript(&self) -> Value {
        let peer = match self.peer {
            Peer::RealGateway => "real-gateway",
            Peer::StandIn => "stand-in",
        };
        let record = locked(&self.record);
        json!({
            "format": "pigloros.client-transcript.v1",
            "peer": peer,
            "truncated": record.truncated,
            "exchanges": record.exchanges,
        })
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
        // Wakes the thread that accepts, so that it sees the proxy is closed.
        drop(TcpStream::connect(self.address));
    }
}

fn exchange(client: &TcpStream, gateway: SocketAddr, record: &Mutex<Record>) -> io::Result<()> {
    client.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut reader = BufReader::new(client);
    // A connection closed before its first byte asked nothing.
    if reader.fill_buf()?.is_empty() {
        return Ok(());
    }
    let request = read_message(&mut reader, false);
    let request = request.inspect_err(|_| locked(record).truncated = true)?;
    refuse_when_full(record)?;
    let mut words = request.start.split(' ');
    let method = words.next().unwrap_or_default();
    let target = words.next().unwrap_or_default();
    let answer = forward(gateway, &request);
    let returned = keep(record, method, target, &request, answer)?;
    returned.map_or(Ok(()), |answer| write_answer(client, &answer))
}

/// A request that could not be recorded is not forwarded.
fn refuse_when_full(record: &Mutex<Record>) -> io::Result<()> {
    let mut record = locked(record);
    let full = record.exchanges.len() >= MAX_EXCHANGES;
    record.truncated |= full;
    drop(record);
    if full {
        return Err(invalid("too many exchanges"));
    }
    Ok(())
}

/// Record one exchange, and give the answer the client is to get.
fn keep(
    record: &Mutex<Record>,
    method: &str,
    target: &str,
    request: &Message,
    answer: io::Result<Message>,
) -> io::Result<Option<Message>> {
    let mut record = locked(record);
    // An answer that cannot be recorded in full makes the transcript incomplete.
    let unrecorded = answer
        .as_ref()
        .is_err_and(|error| error.kind() == io::ErrorKind::InvalidData);
    record.truncated |= unrecorded;
    let answer = answer.ok();
    let asked = (method.to_owned(), target.to_owned());
    let dropped = answer.is_some() && record.drop_next.as_ref() == Some(&asked);
    if dropped {
        record.drop_next = None;
    }
    let returned = answer.filter(|_| !dropped);
    let recorded = returned.as_ref().map(recorded_answer).transpose();
    let recorded = recorded.inspect_err(|_| record.truncated = true)?;
    let n = record.exchanges.len() + 1;
    record.exchanges.push(json!({
        "n": n,
        "method": method,
        "target": target,
        "headers": end_to_end(&request.headers),
        "body": hex(&request.body),
        "answer": recorded,
        "dropped": dropped,
    }));
    drop(record);
    Ok(returned)
}

fn recorded_answer(answer: &Message) -> io::Result<Value> {
    let status = answer.start.split(' ').nth(1);
    let status: u16 = status
        .and_then(|status| status.parse().ok())
        .ok_or_else(|| invalid("a status"))?;
    Ok(json!({
        "status": status,
        "headers": end_to_end(&answer.headers),
        "body": hex(&answer.body),
    }))
}

fn forward(gateway: SocketAddr, request: &Message) -> io::Result<Message> {
    let mut stream = TcpStream::connect(gateway)?;
    stream.set_read_timeout(Some(Duration::from_mins(1)))?;
    stream.write_all(&written(request, !request.body.is_empty()))?;
    read_message(&mut BufReader::new(stream), true)
}

fn write_answer(mut client: &TcpStream, answer: &Message) -> io::Result<()> {
    client.write_all(&written(answer, true))
}

/// `message` for a connection of the proxy's own, which carries this one message. A body that
/// came without a length gets one when `framed`.
fn written(message: &Message, framed: bool) -> Vec<u8> {
    let mut head = vec![message.start.clone()];
    let headers = end_to_end(&message.headers);
    for (name, value) in &headers {
        head.push(format!("{name}: {value}"));
    }
    if framed && header(&headers, "content-length").is_none() {
        head.push(format!("content-length: {}", message.body.len()));
    }
    head.push("connection: close\r\n\r\n".to_owned());
    let mut bytes = head.join("\r\n").into_bytes();
    bytes.extend_from_slice(&message.body);
    bytes
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(each, _)| each.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// The headers without those of one connection, those a `Connection` header names included,
/// and without a length that a transfer encoding overrides.
fn end_to_end(headers: &[(String, String)]) -> Vec<(String, String)> {
    let encoded = header(headers, "transfer-encoding").is_some();
    let mut named: Vec<&str> = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, value)| value.split(',').map(str::trim))
        .collect();
    named.extend(encoded.then_some("content-length"));
    headers
        .iter()
        .filter(|(name, _)| {
            !CONNECTION_HEADERS
                .iter()
                .chain(&named)
                .any(|each| name.eq_ignore_ascii_case(each))
        })
        .cloned()
        .collect()
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// One line without its end, taken from what is left of the head.
fn line(reader: &mut impl BufRead, left: &mut u64) -> io::Result<String> {
    let mut bytes = Vec::new();
    let mut head = Read::by_ref(reader).take(*left);
    let read = head.read_until(b'\n', &mut bytes)?;
    *left -= read as u64;
    if bytes.pop() != Some(b'\n') {
        let cut = io::Error::from(io::ErrorKind::UnexpectedEof);
        return Err(if *left == 0 { invalid("the head") } else { cut });
    }
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    String::from_utf8(bytes).map_err(|_| invalid("no text"))
}

/// Read one message; an answer without a length ends with its connection.
fn read_message(reader: &mut impl BufRead, answer: bool) -> io::Result<Message> {
    let mut left = MAX_HEAD_BYTES;
    let start = line(reader, &mut left)?;
    if start.split(' ').count() < 2 {
        return Err(invalid("a start line"));
    }
    let mut headers = Vec::new();
    loop {
        let text = line(reader, &mut left)?;
        if text.is_empty() {
            break;
        }
        let (name, value) = text.split_once(':').ok_or_else(|| invalid("a header"))?;
        headers.push((name.to_owned(), value.trim().to_owned()));
    }
    let body = read_body(reader, &headers, answer)?;
    Ok(Message {
        start,
        headers,
        body,
    })
}

fn read_body(
    reader: &mut impl BufRead,
    headers: &[(String, String)],
    answer: bool,
) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    if header(headers, "transfer-encoding").is_some() {
        read_chunks(reader, &mut body)?;
    } else if let Some(length) = header(headers, "content-length") {
        let length = length.parse().map_err(|_| invalid("a length"))?;
        append(reader, &mut body, length)?;
    } else if answer {
        let mut rest = Read::by_ref(reader).take(MAX_BODY_BYTES + 1);
        rest.read_to_end(&mut body)?;
        if body.len() as u64 > MAX_BODY_BYTES {
            return Err(invalid("the body"));
        }
    }
    Ok(body)
}

fn read_chunks(reader: &mut impl BufRead, body: &mut Vec<u8>) -> io::Result<()> {
    loop {
        // Each chunk has its own bound; the body's bounds their number.
        let mut left = MAX_HEAD_BYTES;
        let size = line(reader, &mut left)?;
        let size = size.split(';').next().unwrap_or_default().trim();
        let parsed = u64::from_str_radix(size, 16);
        let size = parsed.map_err(|_| invalid("a chunk size"))?;
        if size == 0 {
            break;
        }
        append(reader, body, size)?;
        line(reader, &mut left)?;
    }
    // Trailers are not passed on.
    let mut left = MAX_HEAD_BYTES;
    while !line(reader, &mut left)?.is_empty() {}
    Ok(())
}

/// Read `length` more bytes of a body.
fn append(reader: &mut impl BufRead, body: &mut Vec<u8>, length: u64) -> io::Result<()> {
    if length > MAX_BODY_BYTES - body.len() as u64 {
        return Err(invalid("the body"));
    }
    let mut part = Read::by_ref(reader).take(length);
    if part.read_to_end(body)? as u64 != length {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 15])
        .filter_map(|digit| char::from_digit(u32::from(digit), 16))
        .collect()
}

/// The transcript the offline checker's tests read as a recorded one.
const RECORDED: &str =
    include_str!("../../../../crates/pos-reference/tests/vectors/client_transcript/recorded.json");

/// The golden example whose answer the stand-in gives to an export request.
const ADMITTED: &str =
    include_str!("../../../../contracts/gateway/v1/examples/export-admitted.json");

/// Send `request` as it is, and give everything that came back.
fn call(address: SocketAddr, request: &[u8]) -> TestResult<String> {
    let mut stream = TcpStream::connect(address)?;
    stream.write_all(request)?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer)?;
    Ok(answer)
}

#[test]
fn the_transcript_proxy_records_exchanges_and_drops_one_answer() -> TestResult {
    let stub = Stub::start()?;
    stub.on("GET /health", [Reply::Answer(200, json!({"ok": true}))]);
    let admitted: Value = serde_json::from_str(ADMITTED)?;
    let receipt = admitted["response"]["body"].clone();
    stub.on("POST /v1/me/exports", [Reply::Answer(202, receipt)]);
    let proxy = Proxy::start(stub.address, Peer::StandIn)?;

    let session = format!(
        "GET /health HTTP/1.1\r\nHost: localhost\r\nx-piglor-actor-entity: {ACTOR}\r\n\
         Connection: keep-alive, x-hop\r\nX-Hop: 1\r\n\r\n"
    );
    assert_eq!(
        call(proxy.address, session.as_bytes())?,
        "HTTP/1.1 200 Answer\r\nContent-Type: application/json\r\nCache-Control: no-store\r\n\
         Content-Length: 11\r\nconnection: close\r\n\r\n{\"ok\":true}"
    );
    let body = r#"{"schema_version":1,"include":["events"],"external_copy_acknowledged":true}"#;
    let export = format!(
        "POST /v1/me/exports HTTP/1.1\r\nHost: localhost\r\nx-piglor-actor-entity: {ACTOR}\r\n\
         Idempotency-Key: export-1\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    proxy.drop_answer("POST", "/v1/me/exports");
    assert_eq!(call(proxy.address, export.as_bytes())?, "");
    let answered = call(proxy.address, export.as_bytes())?;
    assert!(
        answered.starts_with("HTTP/1.1 202 Answer\r\n"),
        "{answered}"
    );

    assert_eq!(stub.seen("POST /v1/me/exports").len(), 2);
    assert_eq!(proxy.transcript(), serde_json::from_str::<Value>(RECORDED)?);
    Ok(())
}

#[test]
fn the_transcript_proxy_removes_framing_and_records_a_lost_answer() -> TestResult {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let upstream = listener.local_addr()?;
    let answers = [
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
         2;x=y\r\n{}\r\n0\r\nX-Trail: 1\r\n\r\n",
        "",
        "HTTP/1.1 200 OK\r\n\r\nuntil the end",
    ];
    let serving = thread::spawn(move || -> io::Result<Vec<String>> {
        let mut requests = Vec::new();
        for answer in answers {
            let (mut stream, _) = listener.accept()?;
            let mut request = Vec::new();
            while !request.ends_with(b"hello world") {
                let mut part = [0; 1024];
                let read = stream.read(&mut part)?;
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&part[..read]);
            }
            requests.push(String::from_utf8_lossy(&request).into_owned());
            stream.write_all(answer.as_bytes())?;
        }
        Ok(requests)
    });
    let proxy = Proxy::start(upstream, Peer::StandIn)?;
    let request = b"POST /v1/timelines HTTP/1.1\r\nHost: localhost\r\n\
        Transfer-Encoding: chunked\r\n\r\n6\r\nhello \r\n5\r\nworld\r\n0\r\n\r\n";

    assert_eq!(
        call(proxy.address, request)?,
        "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}"
    );
    assert_eq!(call(proxy.address, request)?, "");
    assert_eq!(
        call(proxy.address, request)?,
        "HTTP/1.1 200 OK\r\ncontent-length: 13\r\nconnection: close\r\n\r\nuntil the end"
    );

    let requests = serving.join().map_err(|_| "the upstream thread")??;
    assert_eq!(
        requests[0],
        "POST /v1/timelines HTTP/1.1\r\nHost: localhost\r\ncontent-length: 11\r\n\
         connection: close\r\n\r\nhello world"
    );
    let transcript = proxy.transcript();
    assert_eq!(transcript["truncated"], false);
    assert_eq!(transcript["exchanges"][0]["body"], "68656c6c6f20776f726c64");
    assert_eq!(transcript["exchanges"][0]["answer"]["body"], "7b7d");
    assert_eq!(transcript["exchanges"][1]["answer"], Value::Null);
    assert_eq!(transcript["exchanges"][1]["dropped"], false);
    Ok(())
}

#[test]
fn the_transcript_proxy_marks_what_it_could_not_record() -> TestResult {
    let stub = Stub::start()?;
    let proxy = Proxy::start(stub.address, Peer::StandIn)?;
    // A connection that asks nothing is no exchange.
    drop(TcpStream::connect(proxy.address)?);
    let request = b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
    call(proxy.address, request)?;
    assert_eq!(proxy.transcript()["truncated"], false);
    assert_eq!(proxy.transcript()["exchanges"][0]["n"], 1);

    let large = b"POST /v1/timelines HTTP/1.1\r\nContent-Length: 9000000\r\n\r\n";
    assert_eq!(call(proxy.address, large)?, "");
    assert_eq!(proxy.transcript()["truncated"], true);
    assert_eq!(
        proxy.transcript()["exchanges"].as_array().map(Vec::len),
        Some(1)
    );
    Ok(())
}

#[test]
fn the_transcript_proxy_sits_between_pos_web_and_a_real_gateway() -> TestResult {
    let host = Host::start(GatewayModeProfileIdV1::Local, &stand_in_client())?;
    let proxy = Proxy::start(host.gateway.address, Peer::RealGateway)?;
    let web = Web::start(&stand_in_client(), proxy.address)?;
    let request = format!(
        "GET /health HTTP/1.1\r\nHost: localhost:{}\r\nConnection: close\r\n\r\n",
        web.port
    );
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, web.port));

    let answer = call(address, request.as_bytes())?;
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    assert_eq!(host.gateway.take(), ["GET /health"]);
    let transcript = proxy.transcript();
    assert_eq!(transcript["peer"], "real-gateway");
    assert_eq!(transcript["exchanges"][0]["target"], "/health");
    assert_eq!(transcript["exchanges"][0]["answer"]["status"], 200);
    Ok(())
}

#[test]
fn the_transcript_proxy_forwards_one_length_and_any_number_of_chunks() -> TestResult {
    let stub = Stub::start()?;
    stub.on("POST /chunks", [Reply::Answer(200, json!({}))]);
    let proxy = Proxy::start(stub.address, Peer::StandIn)?;
    let chunked = format!(
        "POST /chunks HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n\
         {}0\r\n\r\n",
        "1\r\na\r\n".repeat(40_000)
    );
    let named = b"POST /chunks HTTP/1.1\r\nConnection: content-length\r\n\
        Content-Length: 2\r\n\r\nhi";

    for request in [chunked.as_bytes(), named] {
        let answer = call(proxy.address, request)?;
        assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    }
    let seen = stub.seen("POST /chunks");
    assert_eq!(seen[0].body, "a".repeat(40_000));
    assert_eq!(seen[1].body, "hi");
    let transcript = proxy.transcript();
    assert_eq!(transcript["truncated"], false);
    assert_eq!(transcript["exchanges"][0]["headers"], json!([]));
    assert_eq!(transcript["exchanges"][1]["headers"], json!([]));
    Ok(())
}

#[test]
fn the_transcript_proxy_marks_an_answer_without_a_status() -> TestResult {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let upstream = listener.local_addr()?;
    let serving = thread::spawn(move || -> io::Result<()> {
        let (mut stream, _) = listener.accept()?;
        let mut part = [0; 1024];
        let read = stream.read(&mut part)?;
        assert!(read > 0);
        stream.write_all(b"HTTP/1.1 none\r\n\r\n")
    });
    let proxy = Proxy::start(upstream, Peer::StandIn)?;

    let request = b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
    assert_eq!(call(proxy.address, request)?, "");
    serving.join().map_err(|_| "the upstream thread")??;
    assert_eq!(proxy.transcript()["truncated"], true);
    Ok(())
}

#[test]
fn the_transcript_proxy_forwards_nothing_once_it_is_full() -> TestResult {
    let stub = Stub::start()?;
    let proxy = Proxy::start(stub.address, Peer::StandIn)?;
    locked(&proxy.record).exchanges = vec![Value::Null; MAX_EXCHANGES];

    let request = b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
    assert_eq!(call(proxy.address, request)?, "");
    assert_eq!(proxy.transcript()["truncated"], true);
    assert_eq!(stub.seen("GET /health").len(), 0);
    Ok(())
}

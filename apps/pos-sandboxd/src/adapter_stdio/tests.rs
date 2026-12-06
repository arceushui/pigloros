use std::io::Write as _;
use std::os::fd::AsFd as _;

use rustix::fs::{fstat, FileType, OFlags};

use super::*;
use crate::test_fixtures::{TestPayload, TestResult};

/// R10 §8.1 `S`: a 70-byte valid Unavailable observation, an EAO1 frame
/// then an EOE1 frame.
const S: &str = "00000007826445414f3101000000378964454f45310103f6f6f6f688000000000000000058209cd8b956c8795d49680acf9b4a3e44ead3889f3e1f2caf8edbcb156e0d6dc02d";

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .filter_map(|index| u8::from_str_radix(&text[index..index + 2], 16).ok())
        .collect()
}

fn stream() -> Vec<u8> {
    hex(S)
}

/// One length-prefixed frame of `body`.
fn frame(body: &[u8]) -> Vec<u8> {
    let mut framed = u32::try_from(body.len())
        .unwrap_or(u32::MAX)
        .to_be_bytes()
        .to_vec();
    framed.extend_from_slice(body);
    framed
}

#[test]
fn the_framing_predicate_follows_the_r10_section_8_1_streams() {
    let s = stream();
    assert_eq!(s.len(), 70);
    assert!(framed(&s));
    let mut trailing = s.clone();
    trailing.push(0);
    assert!(!framed(&trailing));
    assert!(!framed(&s[..69]));
    assert!(!framed(&[0, 0, 0, 0]));
    assert!(!framed(&s[..11]));
    assert!(!framed(&[]));
    assert!(!framed(&[0]));
}

#[test]
fn the_framing_predicate_checks_every_frame_byte_for_byte() {
    let header = frame(&EAO1_BODY);
    let end = frame(&[0x89, 0x64, 0x45, 0x4f, 0x45, 0x31, 0x01]);
    // Any number of frames may come between the header and the EOE1 frame.
    let mut middle = header.clone();
    middle.extend(frame(&[0x85, 0x64, 0x45, 0x4f, 0x42, 0x31]));
    middle.extend(&end);
    assert!(framed(&middle));
    // The first frame is exactly the EAO1 header.
    let mut other_header = frame(&[0x82, 0x64, 0x45, 0x41, 0x4f, 0x31, 0x02]);
    other_header.extend(&end);
    assert!(!framed(&other_header));
    // Bodies are 1 to 131072 bytes; a longer prefix is malformed.
    let mut oversized = header.clone();
    oversized.extend(&131_073_u32.to_be_bytes());
    oversized.extend(vec![0; 131_073]);
    assert!(!framed(&oversized));
    let mut largest = header.clone();
    largest.extend(frame(&vec![0; 131_072]));
    largest.extend(&end);
    assert!(framed(&largest));
    // A header alone, or a header and further frames without EOE1, is not
    // a stream.
    let mut unterminated = header;
    unterminated.extend(frame(&[1]));
    assert!(!framed(&unterminated));
}

#[test]
fn channels_are_pipes_with_blocking_unit_ends_and_a_checked_null_stderr() -> TestResult {
    let (unit, provider) = open_channels()?;
    let (input, output, error) = unit.into_parts();
    for descriptor in [input.as_fd(), output.as_fd()] {
        assert_eq!(
            FileType::from_raw_mode(fstat(descriptor)?.st_mode),
            FileType::Fifo
        );
        assert!(!fcntl_getfl(descriptor)?.contains(OFlags::NONBLOCK));
    }
    // Exact access modes: stdin read-only, stdout and stderr write-only.
    assert_eq!(fcntl_getfl(&input)? & OFlags::RWMODE, OFlags::RDONLY);
    assert_eq!(fcntl_getfl(&output)? & OFlags::RWMODE, OFlags::WRONLY);
    assert_eq!(fcntl_getfl(&error)? & OFlags::RWMODE, OFlags::WRONLY);
    let null = fstat(&error)?;
    assert_eq!(
        FileType::from_raw_mode(null.st_mode),
        FileType::CharacterDevice
    );
    assert_eq!(null.st_rdev, makedev(1, 3));
    for descriptor in [provider.input.as_fd(), provider.output.as_fd()] {
        assert!(fcntl_getfl(descriptor)?.contains(OFlags::NONBLOCK));
    }
    // Close-on-exec everywhere: no descriptor leaks into another program.
    for descriptor in [
        input.as_fd(),
        output.as_fd(),
        error.as_fd(),
        provider.input.as_fd(),
        provider.output.as_fd(),
    ] {
        assert!(rustix::io::fcntl_getfd(descriptor)?.contains(rustix::io::FdFlags::CLOEXEC));
    }
    // The provider writes stdin and reads stdout.
    let mut adapter_output = std::fs::File::from(std::os::fd::OwnedFd::from(output));
    adapter_output.write_all(b"out")?;
    let mut read = [0; 3];
    assert_eq!(rustix::io::read(&provider.output, &mut read)?, 3);
    assert_eq!(&read, b"out");
    assert_eq!(rustix::io::write(&provider.input, b"in")?, 2);
    Ok(())
}

#[test]
fn a_stderr_target_that_is_not_dev_null_refuses_the_channels() -> TestResult {
    assert!(matches!(
        open_channels_with("/dev/zero"),
        Err(StdioChannelError::NotNullDevice)
    ));
    let file = tempfile::NamedTempFile::new()?;
    let path = file.path().to_str().ok_or("a non-UTF-8 temporary path")?;
    assert!(matches!(
        open_channels_with(path),
        Err(StdioChannelError::NotNullDevice)
    ));
    assert!(matches!(
        open_channels_with("/nonexistent/null"),
        Err(StdioChannelError::Io(_))
    ));
    Ok(())
}

#[tokio::test]
async fn descriptors_the_reactor_refuses_feed_and_capture_nothing() -> TestResult {
    // A regular file cannot be registered with epoll.
    let file = tempfile::tempfile()?;
    let payload: Arc<dyn AttemptPayload> = Arc::new(TestPayload::default());
    let accepted = feed(
        file.try_clone()?.into(),
        &payload,
        None,
        std::future::pending(),
    )
    .await;
    assert_eq!(accepted, 0);
    let captured = capture(file.into(), 10, std::future::pending()).await;
    assert!(captured.bytes.is_empty());
    assert_eq!(captured.stop, CaptureStop::Aborted);
    Ok(())
}

#[tokio::test]
async fn an_unacknowledged_ending_aborts_without_draining_later_output() -> TestResult {
    let (unit, provider) = open_channels()?;
    let (_, output, _) = unit.into_parts();
    let mut output = std::fs::File::from(std::os::fd::OwnedFd::from(output));
    let (written, write_result) = tokio::sync::oneshot::channel();
    let captured = capture(provider.output, 16, async move {
        written
            .send(output.write_all(b"queued after failure"))
            .unwrap_or_default();
        false
    })
    .await;
    write_result.await.map_err(std::io::Error::other)??;
    assert!(captured.bytes.is_empty());
    assert_eq!(captured.stop, CaptureStop::Aborted);
    Ok(())
}

#[tokio::test]
async fn an_unreadable_input_stops_the_feed() -> TestResult {
    let (_unit, provider) = open_channels()?;
    let payload: Arc<dyn AttemptPayload> = Arc::new(TestPayload {
        fail_read: true,
        ..TestPayload::default()
    });
    let accepted = feed(provider.input, &payload, None, std::future::pending()).await;
    assert_eq!(accepted, 0);
    Ok(())
}

#[tokio::test]
async fn a_feed_without_a_representable_deadline_runs_until_it_completes() -> TestResult {
    let (unit, provider) = open_channels()?;
    let payload: Arc<dyn AttemptPayload> = Arc::new(TestPayload::with_input(b"input"));
    let accepted = feed(provider.input, &payload, None, std::future::pending()).await;
    assert_eq!(accepted, 5);
    let mut read = [0; 5];
    let (input, _, _) = unit.into_parts();
    assert_eq!(rustix::io::read(&input, &mut read)?, 5);
    assert_eq!(&read, b"input");
    Ok(())
}

#[test]
fn the_descriptor_digests_the_exact_captured_bytes() -> TestResult {
    let charge = crate::StagingLedger::new(crate::StagingLimits { aggregate_bytes: 0 })
        .reserve_storage(0)?;
    let output = Captured {
        bytes: stream(),
        stop: CaptureStop::EndOfStream,
    }
    .fenced(charge);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"PiglorOS.SandboxOutputBytes.v1\0");
    hasher.update(&stream());
    let descriptor = output.descriptor();
    assert_eq!(descriptor.byte_length, 70);
    assert_eq!(&descriptor.digest, hasher.finalize().as_bytes());
    assert_eq!(
        output.capture(),
        OutputCaptureRecord {
            accepted_bytes: 70,
            ceiling_reached: false,
            complete_frame: true,
        }
    );
    Ok(())
}

/// The name of the function each line of `source` belongs to.
fn enclosing_functions(source: &str) -> Vec<(Option<String>, &str)> {
    let mut current = None;
    source
        .lines()
        .map(|line| {
            if let Some(rest) = line.trim_start().split("fn ").nth(1) {
                if line.trim_start().starts_with("fn ")
                    || line.trim_start().starts_with("async fn ")
                    || line.trim_start().starts_with("pub(crate) fn ")
                    || line.trim_start().starts_with("pub(crate) async fn ")
                    || line.trim_start().starts_with("pub fn ")
                {
                    current = rest
                        .split(|character: char| !character.is_alphanumeric() && character != '_')
                        .next()
                        .map(ToOwned::to_owned);
                }
            }
            (current.clone(), line)
        })
        .collect()
}

/// I2 (R10 §6): the provider only writes the stdin channel, in the feed, and
/// only reads the stdout channel, in the capture.
#[test]
fn the_provider_only_writes_stdin_and_only_reads_stdout() {
    let source = include_str!("../adapter_stdio.rs");
    let production = source
        .split("#[cfg(test)]\n#[cfg_attr(coverage_nightly, coverage(off))]\nmod tests;")
        .next()
        .unwrap_or_default();
    let mut writes = Vec::new();
    let mut reads = Vec::new();
    for (function, line) in enclosing_functions(production) {
        if line.contains("write(") || line.contains("poll_write") {
            writes.push(function.clone());
        }
        if line.contains("io::read(") || line.contains("poll_read") {
            reads.push(function);
        }
    }
    assert_eq!(writes, [Some("write_input".to_owned())]);
    assert_eq!(
        reads,
        [Some("read_output".to_owned()), Some("drain".to_owned())]
    );
    // The feed holds only the stdin end and the capture only the stdout end.
    assert!(production.contains("timed_feed(\n            provider.input,\n            &payload,"));
    assert!(production.contains("capture(provider.output,"));
}

/// The entries of `directory`, without a file named `tests.rs` (it is test code).
fn launcher_entries(directory: &std::path::Path) -> std::io::Result<Vec<std::path::PathBuf>> {
    let mut paths = std::fs::read_dir(directory)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    paths.retain(|path| path.is_dir() || path.file_name().is_some_and(|name| name != "tests.rs"));
    Ok(paths)
}

/// The launcher's source files, every directory below `directory` included.
fn launcher_files(directory: &std::path::Path, files: &mut Vec<std::path::PathBuf>) -> TestResult {
    for path in launcher_entries(directory)? {
        if path.is_dir() {
            launcher_files(&path, files)?;
        } else {
            files.push(path);
        }
    }
    Ok(())
}

/// I9 (R10 §6): the launcher passes fds 0 to 2 through unchanged; it never
/// names stdin or stdout.
#[test]
fn the_launcher_never_touches_stdin_or_stdout() -> TestResult {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/launcher");
    let mut files = Vec::new();
    launcher_files(&directory, &mut files)?;
    for path in &files {
        let source = std::fs::read_to_string(path)?.to_lowercase();
        for name in ["stdin", "stdout", "fd 0", "fd 1"] {
            assert!(!source.contains(name), "{} names {name}", path.display());
        }
    }
    assert!(files.len() >= 8);
    assert!(files
        .iter()
        .any(|path| path.ends_with("launcher/process_identity.rs")));
    assert!(files.iter().all(|path| !path.ends_with("tests.rs")));
    Ok(())
}

#[tokio::test]
async fn a_drain_reads_what_is_queued_then_stops_at_the_empty_pipe() -> TestResult {
    let (read, write) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC)?;
    let mut writer = std::fs::File::from(write);
    writer.write_all(b"abc")?;
    let channel = Receiver::from_owned_fd_unchecked(read)?;
    let mut bytes = Vec::new();
    assert_eq!(drain(&channel, 16, &mut bytes), CaptureStop::EndOfStream);
    assert_eq!(bytes, b"abc");
    Ok(())
}

#[test]
fn each_read_outcome_has_its_capture_stop() {
    let mut bytes = Vec::new();
    assert_eq!(take(&mut bytes, Ok(&[]), 3), Some(CaptureStop::EndOfStream));
    assert_eq!(take(&mut bytes, Ok(&[1, 2]), 3), None);
    assert_eq!(take(&mut bytes, Ok(&[3, 4]), 3), Some(CaptureStop::Ceiling));
    assert_eq!(bytes, [1, 2, 3]);
    let drained = Err(std::io::ErrorKind::WouldBlock.into());
    assert_eq!(take(&mut bytes, drained, 3), Some(CaptureStop::EndOfStream));
    let failed = Err(std::io::ErrorKind::BrokenPipe.into());
    assert_eq!(take(&mut bytes, failed, 3), Some(CaptureStop::Aborted));
}

#[test]
fn the_capture_never_holds_more_memory_than_its_limit() {
    let mut bytes = Vec::new();
    let limit = 100_000;
    let chunk = vec![7; 30_000];
    for _ in 0..3 {
        assert_eq!(accept(&mut bytes, &chunk, limit), None);
        assert!(bytes.capacity() <= 100_000);
    }
    assert_eq!(
        accept(&mut bytes, &chunk, limit),
        Some(CaptureStop::Ceiling)
    );
    assert_eq!(bytes.len(), 100_000);
    assert_eq!(bytes.capacity(), 100_000);
}

#[test]
fn the_admitted_execution_is_the_production_payload() -> TestResult {
    use crate::test_fixtures::attempt_directory::require_isolated_root;

    if !require_isolated_root(
        "adapter_stdio::tests::the_admitted_execution_is_the_production_payload",
    )
    .map_err(|error| error.to_string())?
    {
        return Ok(());
    }
    let installation =
        pos_reference::provider_admission::test_support::StagedInstallation::stage_execution()
            .map_err(|error| error.to_string())?;
    let ledger = crate::StagingLedger::new(crate::StagingLimits {
        aggregate_bytes: 512 * 1024 * 1024,
    });
    let (_staging, verified) =
        crate::test_fixtures::staged_execution::verified_input(&installation, &ledger)
            .map_err(|error| error.to_string())?;
    let output_limit = verified.entry().policy().effective_limits()[8].value;
    let payload: Arc<dyn AttemptPayload> = verified.entry().retain();
    let input = installation.input();
    assert_eq!(payload.input_len(), u64::try_from(input.len())?);
    let mut read = vec![0; input.len()];
    payload.read_input_at(&mut read, 0)?;
    assert_eq!(read, input);
    // The attempt's one output: exactly ELM1[8] bytes, reserved once.
    let before = ledger.usage().reserved_bytes;
    let _charge = payload
        .reserve_output()
        .ok_or("the first output reservation was refused")??;
    assert_eq!(ledger.usage().reserved_bytes - before, output_limit);
    assert!(payload.reserve_output().is_none());
    Ok(())
}

// Each read asks for one byte past what ELM1[8] still allows, and for at
// most one 64 KiB chunk.
#[test]
fn each_read_asks_for_one_byte_past_the_ceiling_at_most_one_chunk() {
    assert_eq!(room(10, 4), 7);
    assert_eq!(room(10, 10), 1);
    assert_eq!(room(65_534, 0), 65_535);
    assert_eq!(room(65_535, 0), 65_536);
    assert_eq!(room(1 << 20, 0), 65_536);
    assert_eq!(room(u64::MAX, 0), 65_536);
}

// The capture's memory doubles until it would pass the ceiling, and grows
// only when the accepted bytes would not fit.
#[test]
fn the_capture_doubles_its_capacity_up_to_its_limit() {
    let mut bytes = Vec::new();
    let limit = 100_000;
    for (read, capacity) in [
        (10_000, 10_000),
        (5_000, 20_000),
        (5_000, 20_000),
        (30_000, 50_000),
        (50_000, 100_000),
    ] {
        assert_eq!(accept(&mut bytes, &vec![7; read], limit), None);
        // `reserve_exact` may allocate more than it is asked for, so only the
        // requested step is pinned: at least it, and short of the next one.
        assert!(
            (capacity..2 * capacity).contains(&bytes.capacity()),
            "after {} bytes: {}",
            bytes.len(),
            bytes.capacity()
        );
    }
    assert_eq!(accept(&mut bytes, &[7], limit), Some(CaptureStop::Ceiling));
    assert_eq!(bytes.len(), 100_000);
}

/// A payload that records the offset and length of each input read.
#[derive(Debug)]
struct Recorded {
    payload: TestPayload,
    reads: std::sync::Mutex<Vec<(u64, usize)>>,
}

impl AttemptPayload for Recorded {
    fn input_len(&self) -> u64 {
        self.payload.input_len()
    }

    fn read_input_at(&self, buffer: &mut [u8], offset: u64) -> io::Result<()> {
        self.reads
            .lock()
            .map_err(|_| io::Error::other("poisoned read log"))?
            .push((offset, buffer.len()));
        self.payload.read_input_at(buffer, offset)
    }

    fn reserve_output(&self) -> Option<Result<StagingCharge, OutputReservationRefused>> {
        self.payload.reserve_output()
    }
}

#[tokio::test]
async fn the_feed_reads_the_input_in_chunks_of_64_kib() -> TestResult {
    let (unit, provider) = open_channels()?;
    let (stdin, _, _) = unit.into_parts();
    // The adapter drains its stdin, which holds less than the input.
    let reader = std::thread::spawn(move || {
        let mut all = Vec::new();
        let mut stdin = std::fs::File::from(std::os::fd::OwnedFd::from(stdin));
        std::io::Read::read_to_end(&mut stdin, &mut all).map(|_| all)
    });
    let mut input = vec![7; 65_536];
    input.extend_from_slice(b"tail!");
    let recorded = Arc::new(Recorded {
        payload: TestPayload::with_input(&input),
        reads: std::sync::Mutex::default(),
    });
    let payload = Arc::clone(&recorded) as Arc<dyn AttemptPayload>;
    let accepted = feed(provider.input, &payload, None, std::future::pending()).await;
    assert_eq!(accepted, 65_541);
    assert_eq!(
        *recorded.reads.lock().map_err(|_| "poisoned read log")?,
        [(0, 65_536), (65_536, 5)]
    );
    assert_eq!(reader.join().map_err(|_| "the reader panicked")??, input);
    Ok(())
}

// The window is open only while its deadline is still ahead: one that closes
// as the feed starts writes nothing, and the feed closes the channel.
#[tokio::test(start_paused = true)]
async fn a_window_closing_as_the_feed_starts_writes_nothing() -> TestResult {
    let (unit, provider) = open_channels()?;
    // Off a millisecond tick, so the window's timer is not due at once.
    tokio::time::advance(Duration::from_micros(500)).await;
    let payload: Arc<dyn AttemptPayload> = Arc::new(TestPayload::with_input(b"input"));
    let deadline = tokio::time::Instant::now();
    let accepted = feed(
        provider.input,
        &payload,
        Some(deadline),
        std::future::pending(),
    )
    .await;
    assert_eq!(accepted, 0);
    let (stdin, _, _) = unit.into_parts();
    let mut read = [0; 1];
    assert_eq!(rustix::io::read(&stdin, &mut read)?, 0);
    Ok(())
}

// The payload every test attempt shares reserves as often as it is asked:
// more charges at once than a default payload's ledger holds.
#[test]
fn the_shared_test_payload_reserves_as_often_as_it_is_asked() {
    let payload = crate::test_fixtures::shared_test_payload();
    let charges: Vec<_> = (0..2_000).map(|_| payload.reserve_output()).collect();
    assert!(charges.iter().all(|charge| matches!(charge, Some(Ok(_)))));
}

/// A clock that cannot report the time.
fn broken_clock() -> io::Result<u64> {
    Err(io::ErrorKind::InvalidData.into())
}

/// A clock that reports the feed's start and then cannot report its finish.
///
/// `MonotonicClock` is a plain `fn`, so the read count is a process-wide
/// static: the first read succeeds and every later read fails. It must stay
/// the only test in its process that uses this clock; that holds under both
/// nextest and `cargo test`.
fn clock_failing_after_one_read() -> io::Result<u64> {
    static READS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    if READS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
        Ok(1_000)
    } else {
        broken_clock()
    }
}

/// Run the feed and the capture of `input` with `clock`, the unit closing
/// its stdout at once; the feed's record and what reached the unit's stdin.
async fn run_with(clock: MonotonicClock, input: &[u8]) -> TestResult<(AdapterIo, Vec<u8>)> {
    let (unit, provider) = open_channels()?;
    let (stdin, stdout, _) = unit.into_parts();
    drop(stdout);
    let charge = crate::StagingLedger::new(crate::StagingLimits { aggregate_bytes: 0 })
        .reserve_storage(0)?;
    let channels = AdapterChannels {
        provider,
        payload: Arc::new(TestPayload::with_input(input)),
        output_limit: 10,
        input_window_ms: 60_000,
        charge,
        clock,
    };
    let (_ended, on_end) = watch::channel(None);
    let io = channels.run(on_end).await;
    let mut fed = vec![0; input.len() + 1];
    let read = rustix::io::read(&stdin, &mut fed)?;
    fed.truncate(read);
    Ok((io, fed))
}

// R9 Amendment 1 change F: an unreadable feed start never starts the feed
// and closes its write end; either unreadable time leaves `adapter-input`
// unreadable, never a substitute time.
#[tokio::test]
async fn an_unreadable_feed_start_never_starts_the_feed() -> TestResult {
    let (io, fed) = run_with(broken_clock, b"input").await?;
    assert_eq!(io.input(), None);
    // End of file: nothing was written and the write end is closed.
    assert!(fed.is_empty());
    assert_eq!(io.output().capture().accepted_bytes, 0);
    Ok(())
}

#[tokio::test]
async fn an_unreadable_feed_finish_leaves_the_feed_untimed() -> TestResult {
    let (io, fed) = run_with(clock_failing_after_one_read, b"input").await?;
    assert_eq!(io.input(), None);
    assert_eq!(fed, b"input");
    Ok(())
}

#[tokio::test]
async fn a_readable_clock_times_the_feed() -> TestResult {
    let (io, fed) = run_with(crate::launcher::clock::monotonic_ns, b"input").await?;
    let input = io.input().ok_or("the feed was not timed")?;
    assert_eq!((input.expected_bytes, input.accepted_bytes), (5, 5));
    assert_eq!(input.deadline - input.start, 60_000_000_000);
    assert!(input.start <= input.finish && input.complete);
    assert_eq!(fed, b"input");
    Ok(())
}

/// The output records cut a multi-chunk capture at exact 1 MiB offsets,
/// each record carrying its own index, offset and bytes, contiguous from
/// index zero and accepted by the selector's stream validator.
#[test]
fn output_records_cut_the_capture_at_every_chunk_offset() -> TestResult {
    use pos_reference::sandbox_provider_protocol::{PayloadDirection, PayloadStreamValidator};
    let chunk = SandboxPayloadChunk::CHUNK_BYTES;
    let bytes: Vec<u8> = (0..2 * chunk + 3)
        .map(|byte| byte.to_le_bytes()[0])
        .collect();
    let charge = crate::StagingLedger::new(crate::StagingLimits { aggregate_bytes: 0 })
        .reserve_storage(0)?;
    let released = ReleasedOutput {
        bytes: bytes.clone(),
        charge,
    };
    let records = released.into_records([2; 32], [3; 16], [4; 16])?;
    assert_eq!(records.records().len(), 3);
    let mut hasher = blake3::Hasher::new();
    hasher.update(OUTPUT_DOMAIN);
    hasher.update(&bytes);
    let mut validator = PayloadStreamValidator::new(
        [2; 32],
        [3; 16],
        [4; 16],
        PayloadDirection::Output,
        PayloadDescriptor {
            byte_length: bytes.len() as u64,
            digest: *hasher.finalize().as_bytes(),
        },
    )?;
    for (index, record) in records.records().iter().enumerate() {
        let decoded = SandboxPayloadChunk::from_canonical_cbor(record)?;
        let start = index * chunk;
        assert_eq!(decoded.index, index as u64);
        assert_eq!(decoded.offset, start as u64);
        assert_eq!(
            decoded.bytes,
            bytes[start..(start + chunk).min(bytes.len())]
        );
        validator.accept(&decoded)?;
    }
    validator.finish()?;
    Ok(())
}

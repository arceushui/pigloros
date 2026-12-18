use std::io::{self, Read, Write};
use zeroize::Zeroizing;

use pos_crypto::plugin_execution::DeterministicBudgetV1;
use pos_runtime::community_plugin_host::{
    MAX_OBSERVATION_BYTES_V1, MAX_STATE_BYTES_V1, MAX_TRACE_ANNOTATION_BYTES_V1,
};

use crate::ipc::MAX_WORKER_COMPONENT_BYTES_V1;

pub(crate) const MIB: usize = 1_048_576;
const REQUEST_ENVELOPE_BYTES: usize = MIB;
const RESPONSE_ENVELOPE_BYTES: u64 = MIB as u64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameFaultV1 {
    Truncated,
    OutOfBounds,
    Trailing,
    Io,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkerFrameLimitsV1 {
    response_bytes: usize,
}

impl WorkerFrameLimitsV1 {
    pub const REQUEST_BYTES: usize = MAX_WORKER_COMPONENT_BYTES_V1
        + MAX_OBSERVATION_BYTES_V1
        + MAX_STATE_BYTES_V1
        + REQUEST_ENVELOPE_BYTES;

    #[must_use]
    pub fn for_limits(limits: &DeterministicBudgetV1) -> Self {
        let response = limits
            .event_bytes
            .saturating_add(limits.state_bytes)
            .saturating_add(limits.log_bytes)
            .saturating_add(MAX_TRACE_ANNOTATION_BYTES_V1 as u64)
            .saturating_add(RESPONSE_ENVELOPE_BYTES);
        Self {
            response_bytes: usize::try_from(response).unwrap_or(usize::MAX),
        }
    }

    #[must_use]
    pub const fn response_bytes(&self) -> usize {
        self.response_bytes
    }
}

/// # Errors
/// Returns `OutOfBounds` for an empty or over-limit body, or `Io` on stream failure.
pub fn write_frame(
    writer: &mut impl Write,
    bytes: &[u8],
    limit: usize,
) -> Result<(), FrameFaultV1> {
    let length = u32::try_from(bytes.len())
        .ok()
        .filter(|_| (1..=limit).contains(&bytes.len()))
        .ok_or(FrameFaultV1::OutOfBounds)?;
    let prefix = Zeroizing::new(length.to_be_bytes());
    writer
        .write_all(&*prefix)
        .and_then(|()| writer.write_all(bytes))
        .and_then(|()| writer.flush())
        .map_err(|_| FrameFaultV1::Io)
}

/// # Errors
/// Returns `Truncated`, `OutOfBounds` for a zero or over-limit length, or `Io`.
pub fn read_frame(
    reader: &mut impl Read,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, FrameFaultV1> {
    let mut prefix = Zeroizing::new([0; 4]);
    read_exactly(reader, &mut *prefix)?;
    let length = usize::try_from(u32::from_be_bytes(*prefix))
        .ok()
        .filter(|length| (1..=limit).contains(length))
        .ok_or(FrameFaultV1::OutOfBounds)?;
    let mut bytes = Zeroizing::new(vec![0; length]);
    read_exactly(reader, &mut bytes).map(|()| bytes)
}

/// # Errors
/// Returns `Trailing` if unread bytes remain, or `Io` on stream failure.
pub fn require_end(reader: &mut impl Read) -> Result<(), FrameFaultV1> {
    let mut byte = [0];
    match reader.read(&mut byte) {
        Ok(0) => Ok(()),
        Ok(_) => Err(FrameFaultV1::Trailing),
        Err(_) => Err(FrameFaultV1::Io),
    }
}

fn read_exactly(reader: &mut impl Read, buffer: &mut [u8]) -> Result<(), FrameFaultV1> {
    reader.read_exact(buffer).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            FrameFaultV1::Truncated
        } else {
            FrameFaultV1::Io
        }
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    struct Broken;

    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("broken"))
        }
    }

    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("broken"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("broken"))
        }
    }

    struct Unflushable(Vec<u8>);

    impl Write for Unflushable {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("unflushable"))
        }
    }

    #[test]
    fn frames_round_trip_up_to_the_limit() {
        let mut out = Vec::new();
        assert_eq!(write_frame(&mut out, b"abc", 3), Ok(()));
        assert_eq!(out, [0, 0, 0, 3, b'a', b'b', b'c']);
        let mut reader = out.as_slice();
        assert_eq!(
            read_frame(&mut reader, 3),
            Ok(Zeroizing::new(b"abc".to_vec()))
        );
        assert_eq!(require_end(&mut reader), Ok(()));
        let mut large = Vec::new();
        assert_eq!(write_frame(&mut large, &[7; 300], 300), Ok(()));
        assert_eq!(large[..4], [0, 0, 1, 44]);
        assert_eq!(
            read_frame(&mut large.as_slice(), 300),
            Ok(Zeroizing::new(vec![7; 300]))
        );
    }

    #[test]
    fn empty_and_over_limit_frames_are_never_written() {
        let mut out = Vec::new();
        assert_eq!(
            write_frame(&mut out, b"", 3),
            Err(FrameFaultV1::OutOfBounds)
        );
        assert_eq!(
            write_frame(&mut out, b"abcd", 3),
            Err(FrameFaultV1::OutOfBounds)
        );
        assert!(out.is_empty());
        assert_eq!(write_frame(&mut Broken, b"a", 1), Err(FrameFaultV1::Io));
        let mut unflushable = Unflushable(Vec::new());
        assert_eq!(
            write_frame(&mut unflushable, b"a", 1),
            Err(FrameFaultV1::Io)
        );
        assert_eq!(unflushable.0, [0, 0, 0, 1, b'a']);
    }

    #[test]
    fn malformed_frames_are_faults() {
        let read = |bytes: &[u8], limit| read_frame(&mut &bytes[..], limit);
        assert_eq!(read(&[0, 0, 0, 0], 3), Err(FrameFaultV1::OutOfBounds));
        assert_eq!(
            read(&[0, 0, 0, 4, 1, 2, 3, 4], 3),
            Err(FrameFaultV1::OutOfBounds)
        );
        assert_eq!(read(&[0, 0, 0, 3, 1, 2], 3), Err(FrameFaultV1::Truncated));
        assert_eq!(read(&[0, 0], 3), Err(FrameFaultV1::Truncated));
        assert_eq!(read(&[], 3), Err(FrameFaultV1::Truncated));
        assert_eq!(read_frame(&mut Broken, 3), Err(FrameFaultV1::Io));
        assert_eq!(require_end(&mut &[0][..]), Err(FrameFaultV1::Trailing));
        assert_eq!(require_end(&mut Broken), Err(FrameFaultV1::Io));
    }

    #[test]
    fn frame_limits_follow_the_effective_budget() {
        let limits = DeterministicBudgetV1 {
            event_bytes: 10,
            state_bytes: 200,
            log_bytes: 3_000,
            ..DeterministicBudgetV1::MINIMA
        };
        let frames = WorkerFrameLimitsV1::for_limits(&limits);
        assert_eq!(frames.response_bytes(), 2 * MIB + 3_210);
        let saturated = DeterministicBudgetV1 {
            event_bytes: u64::MAX,
            ..limits
        };
        let frames = WorkerFrameLimitsV1::for_limits(&saturated);
        assert_eq!(frames.response_bytes(), usize::MAX);
        assert_eq!(
            WorkerFrameLimitsV1::REQUEST_BYTES,
            MAX_WORKER_COMPONENT_BYTES_V1 + 3 * MIB
        );
    }
}

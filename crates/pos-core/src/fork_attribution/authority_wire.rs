use crate::crypto::CanonicalSink;

use super::{bytes, hash, text, ForkAttributionCodecErrorV1 as Error, Reader};
use crate::{Hash, KeyRoleV1};

pub(super) const NULL: u8 = 0xf6;

impl<'a> Reader<'a> {
    pub(super) fn null(&mut self) -> bool {
        if self.bytes.get(self.offset) == Some(&NULL) {
            self.offset += 1;
            true
        } else {
            false
        }
    }

    pub(super) fn record(&mut self, maximum: usize) -> Result<&'a [u8], Error> {
        self.bytes(maximum).and_then(nonempty)
    }

    pub(super) fn optional_record(&mut self, maximum: usize) -> Result<Option<&'a [u8]>, Error> {
        if self.null() {
            Ok(None)
        } else {
            self.record(maximum).map(Some)
        }
    }

    pub(super) fn bounded_len(&mut self, maximum: usize) -> Result<usize, Error> {
        self.array_len().and_then(|count| {
            if count > maximum {
                Err(Error::FieldOutOfBounds)
            } else {
                Ok(count)
            }
        })
    }

    pub(super) fn records(
        &mut self,
        maximum_count: usize,
        maximum_bytes: usize,
    ) -> Result<Vec<Vec<u8>>, Error> {
        let count = self.bounded_len(maximum_count)?;
        (0..count)
            .map(|_| self.record(maximum_bytes).map(<[u8]>::to_vec))
            .collect()
    }

    pub(super) fn bounded_text(&mut self, maximum: usize) -> Result<String, Error> {
        // A length that does not fit `usize` is necessarily over the bound.
        let length = usize::try_from(self.head(3)?).unwrap_or(usize::MAX);
        if length > maximum {
            return Err(Error::FieldOutOfBounds);
        }
        std::str::from_utf8(self.take(length)?)
            .map(str::to_owned)
            .map_err(|_| Error::InvalidEncoding)
    }

    pub(super) fn optional_hash(&mut self) -> Result<Option<Hash>, Error> {
        if self.null() {
            Ok(None)
        } else {
            self.hash().map(Some)
        }
    }

    pub(super) fn code(&mut self) -> Result<u8, Error> {
        self.uint()
            .and_then(|code| u8::try_from(code).map_err(|_| Error::InvalidEncoding))
    }

    pub(super) fn role(&mut self) -> Result<KeyRoleV1, Error> {
        self.code()
            .and_then(|code| KeyRoleV1::from_code(code).map_err(|_| Error::InvalidEncoding))
    }
}

const fn nonempty(value: &[u8]) -> Result<&[u8], Error> {
    if value.is_empty() {
        Err(Error::FieldOutOfBounds)
    } else {
        Ok(value)
    }
}

pub(super) fn encode_optional_fixed<const N: usize>(
    out: &mut impl CanonicalSink,
    value: Option<[u8; N]>,
) {
    if let Some(value) = value {
        bytes(out, &value);
    } else {
        out.push(NULL);
    }
}

pub(super) fn encode_optional_hash(out: &mut impl CanonicalSink, value: Option<Hash>) {
    if let Some(value) = value {
        hash(out, value);
    } else {
        out.push(NULL);
    }
}

pub(super) fn encode_optional_text(out: &mut impl CanonicalSink, value: Option<&str>) {
    if let Some(value) = value {
        text(out, value);
    } else {
        out.push(NULL);
    }
}

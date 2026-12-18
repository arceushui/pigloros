use std::marker::PhantomData;

pub trait StrictCborError {
    fn invalid_encoding(ordinal: u8) -> Self;
    fn bounds_exceeded(ordinal: u8) -> Self;
}

pub struct Reader<'a, E> {
    bytes: &'a [u8],
    offset: usize,
    ordinal: u8,
    error: PhantomData<fn() -> E>,
}

impl<'a, E: StrictCborError> Reader<'a, E> {
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            offset: 0,
            ordinal: 0,
            error: PhantomData,
        }
    }

    pub const fn at(&mut self, ordinal: u8) {
        self.ordinal = ordinal;
    }

    #[must_use]
    pub const fn ordinal(&self) -> u8 {
        self.ordinal
    }

    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    #[must_use]
    pub fn invalid(&self) -> E {
        E::invalid_encoding(self.ordinal)
    }

    #[must_use]
    pub fn exceeded(&self) -> E {
        E::bounds_exceeded(self.ordinal)
    }

    fn byte(&mut self) -> Result<u8, E> {
        let Some(&byte) = self.bytes.get(self.offset) else {
            return Err(self.invalid());
        };
        self.offset += 1;
        Ok(byte)
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], E> {
        if count > self.bytes.len() - self.offset {
            return Err(self.invalid());
        }
        let end = self.offset + count;
        let bytes = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(bytes)
    }

    /// # Errors
    /// Returns the invalid-encoding error for a truncated head, a reserved or
    /// indefinite additional-information value, or an argument that is not in
    /// its shortest form.
    pub fn head(&mut self) -> Result<(u8, u64), E> {
        let first = self.byte()?;
        let small = first & 31;
        let (width, minimum) = match small {
            0..=23 => return Ok((first >> 5, u64::from(small))),
            24 => (1, 24),
            25 => (2, 0x100),
            26 => (4, 0x1_0000),
            27 => (8, 0x1_0000_0000),
            _ => return Err(self.invalid()),
        };
        let mut buffer = [0; 8];
        buffer[8 - width..].copy_from_slice(self.take(width)?);
        let value = u64::from_be_bytes(buffer);
        if value < minimum {
            return Err(self.invalid());
        }
        Ok((first >> 5, value))
    }

    fn bounded(&self, count: u64, max: usize) -> Result<usize, E> {
        usize::try_from(count)
            .ok()
            .filter(|count| *count <= max)
            .ok_or_else(|| self.exceeded())
    }

    /// # Errors
    /// Returns the invalid-encoding error for an item that is not a definite
    /// array, and the bounds error for a count above `max`.
    pub fn array(&mut self, max: usize) -> Result<usize, E> {
        let (major, count) = self.head()?;
        if major != 4 {
            return Err(self.invalid());
        }
        self.bounded(count, max)
    }

    /// # Errors
    /// Returns the invalid-encoding error for an item that is not a definite
    /// array of exactly `members` members.
    pub fn fixed_array(&mut self, members: u64) -> Result<(), E> {
        if self.head()? == (4, members) {
            Ok(())
        } else {
            Err(self.invalid())
        }
    }

    /// # Errors
    /// Returns the invalid-encoding error for an item that is not an unsigned
    /// integer.
    pub fn unsigned(&mut self) -> Result<u64, E> {
        let (major, value) = self.head()?;
        if major != 0 {
            return Err(self.invalid());
        }
        Ok(value)
    }

    /// # Errors
    /// Returns the invalid-encoding error for an item that is not an integer
    /// or does not fit `i64`.
    pub fn signed(&mut self) -> Result<i64, E> {
        let (major, value) = self.head()?;
        match major {
            0 => i64::try_from(value).map_err(|_| self.invalid()),
            1 => i64::try_from(value)
                .map(|value| -1 - value)
                .map_err(|_| self.invalid()),
            _ => Err(self.invalid()),
        }
    }

    /// # Errors
    /// Returns the invalid-encoding error for an item that is not text, a
    /// truncated body or invalid UTF-8, and the bounds error for a length
    /// above `max`.
    pub fn text(&mut self, max: usize) -> Result<&'a str, E> {
        let (major, length) = self.head()?;
        if major != 3 {
            return Err(self.invalid());
        }
        let length = self.bounded(length, max)?;
        std::str::from_utf8(self.take(length)?).map_err(|_| self.invalid())
    }

    /// # Errors
    /// Returns the invalid-encoding error for an item that is not text, or a
    /// body that is cut short.
    pub fn exact_text(&mut self, expected: &str) -> Result<bool, E> {
        let (major, length) = self.head()?;
        if major != 3 {
            return Err(self.invalid());
        }
        if u64::try_from(expected.len()) != Ok(length) {
            return Ok(false);
        }
        Ok(self.take(expected.len())? == expected.as_bytes())
    }

    /// # Errors
    /// Returns the invalid-encoding error for an item that is not a byte
    /// string or a body that is cut short, and the bounds error for a length
    /// above `max`.
    pub fn byte_string(&mut self, max: usize) -> Result<&'a [u8], E> {
        let (major, length) = self.head()?;
        if major != 2 {
            return Err(self.invalid());
        }
        let length = self.bounded(length, max)?;
        self.take(length)
    }

    /// # Errors
    /// Returns the invalid-encoding error for an item that is not a byte
    /// string of exactly `N` bytes.
    pub fn bytes<const N: usize>(&mut self) -> Result<[u8; N], E> {
        let (major, length) = self.head()?;
        if major != 2 || usize::try_from(length) != Ok(N) {
            return Err(self.invalid());
        }
        self.fixed()
    }

    pub fn null(&mut self) -> bool {
        let null = self.bytes.get(self.offset) == Some(&0xf6);
        self.offset += usize::from(null);
        null
    }

    /// # Errors
    /// As [`Self::bytes`], when the item is not `null`.
    pub fn optional_bytes<const N: usize>(&mut self) -> Result<Option<[u8; N]>, E> {
        if self.null() {
            Ok(None)
        } else {
            self.bytes::<N>().map(Some)
        }
    }

    /// # Errors
    /// Returns the invalid-encoding error for an item that is neither `false`
    /// nor `true`.
    pub fn boolean(&mut self) -> Result<bool, E> {
        match self.byte()? {
            0xf4 => Ok(false),
            0xf5 => Ok(true),
            _ => Err(self.invalid()),
        }
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], E> {
        self.take(N)
            .map(|bytes| std::array::from_fn(|index| bytes[index]))
    }

    /// # Errors
    /// Returns the invalid-encoding error for an item that is not a float, a
    /// truncated argument, or a float that a narrower precision holds.
    pub fn float(&mut self) -> Result<f64, E> {
        let initial = self.byte()?;
        let value = match initial {
            0xf9 => self.fixed().map(|bytes| half(u16::from_be_bytes(bytes))),
            0xfa => self
                .fixed()
                .map(|bytes| f64::from(f32::from_bits(u32::from_be_bytes(bytes)))),
            0xfb => self
                .fixed()
                .map(|bytes| f64::from_bits(u64::from_be_bytes(bytes))),
            _ => Err(self.invalid()),
        };
        value.and_then(|value| {
            if shortest_float(value).0 == initial {
                Ok(value)
            } else {
                Err(self.invalid())
            }
        })
    }

    /// # Errors
    /// Returns the invalid-encoding error when bytes remain after the last
    /// item.
    pub fn finish(&self) -> Result<(), E> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(self.invalid())
        }
    }
}

fn half(bits: u16) -> f64 {
    let fraction = f64::from(bits & 0x3ff);
    let exponent = i32::from((bits >> 10) & 0x1f);
    let magnitude = if exponent == 0 {
        fraction * 2_f64.powi(-24)
    } else {
        (fraction + 1024.0) * 2_f64.powi(exponent - 25)
    };
    if bits & 0x8000 == 0 {
        magnitude
    } else {
        -magnitude
    }
}

const DOUBLE_FRACTION: u64 = (1 << 52) - 1;

fn narrowed(double: u64, exponent_bits: u64, fraction_bits: u64) -> Option<u64> {
    let bias = (1 << (exponent_bits - 1)) - 1;
    let exponent = (double >> 52) & 0x7ff;
    // The implicit bit 52 lies above the 52 fraction bits, so the sum sets it.
    let significand = (double & DOUBLE_FRACTION) + (u64::from(exponent != 0) << 52);
    let normal = exponent + bias > 1023;
    let (target, shift) = if normal {
        (exponent + bias - 1023, 52 - fraction_bits)
    } else {
        // `exponent <= 1023 - bias` here, so the shift is at least 53 - fraction_bits.
        (0, 1076 - fraction_bits - bias - exponent)
    };
    // A shift of 64 or more is exact only for a zero significand, which any
    // shift keeps zero, so capping the applied shift at 63 changes no result.
    let exact = u64::from(significand.trailing_zeros()) >= shift.min(64);
    (exact && target < (1 << exponent_bits) - 1).then(|| {
        // The sign, exponent and fraction fields do not overlap, so the sums
        // place each field without carries.
        ((double >> 63) << (exponent_bits + fraction_bits))
            + (target << fraction_bits)
            + ((significand >> shift.min(63)) & ((1 << fraction_bits) - 1))
    })
}

pub(crate) fn shortest_float(value: f64) -> (u8, usize, u64) {
    let bits = value.to_bits();
    narrowed(bits, 5, 10)
        .map(|narrow| (0xf9, 2, narrow))
        .or_else(|| narrowed(bits, 8, 23).map(|narrow| (0xfa, 4, narrow)))
        .unwrap_or((0xfb, 8, bits))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[derive(Debug, Eq, PartialEq)]
    enum Fault {
        Invalid,
        Exceeded,
    }

    impl StrictCborError for Fault {
        fn invalid_encoding(_ordinal: u8) -> Self {
            Self::Invalid
        }

        fn bounds_exceeded(_ordinal: u8) -> Self {
            Self::Exceeded
        }
    }

    fn reader(bytes: &[u8]) -> Reader<'_, Fault> {
        Reader::new(bytes)
    }

    #[test]
    fn byte_strings_are_read_up_to_their_bound() {
        let mut empty = reader(&[0x40]);
        assert_eq!(empty.byte_string(0), Ok(&[][..]));
        let mut exact = reader(&[0x43, 1, 2, 3]);
        assert_eq!(exact.byte_string(3), Ok(&[1, 2, 3][..]));
        assert_eq!(exact.finish(), Ok(()));
        let mut long = reader(&[0x58, 0x19, 0]);
        assert_eq!(long.byte_string(24), Err(Fault::Exceeded));
        let mut wide = reader(&[0x58, 0x18]);
        assert_eq!(wide.byte_string(23), Err(Fault::Exceeded));
    }

    #[test]
    fn byte_strings_reject_other_items_and_cut_bodies() {
        for (bytes, fault) in [
            (&[0x61, b'a'][..], Fault::Invalid),
            (&[0x81, 0x00], Fault::Invalid),
            (&[0x42, 1], Fault::Invalid),
            (&[0x58, 0x01, 1], Fault::Invalid),
            (&[0x5f, 0xff], Fault::Invalid),
            (&[], Fault::Invalid),
        ] {
            assert_eq!(reader(bytes).byte_string(8), Err(fault), "{bytes:?}");
        }
    }

    #[test]
    fn finish_reports_trailing_bytes() {
        let mut one = reader(&[0x01, 0x02]);
        assert_eq!(one.unsigned(), Ok(1));
        assert_eq!(one.finish(), Err(Fault::Invalid));
        assert_eq!(one.unsigned(), Ok(2));
        assert_eq!(one.finish(), Ok(()));
    }

    #[test]
    fn floats_at_a_precision_ceiling_take_the_next_width() {
        // The largest half and single stay in their width; the next power of
        // two needs the wider one, never the all-ones (infinity) exponent.
        for (value, shortest) in [
            (65_504.0, (0xf9, 2, 0x7bff)),
            (65_536.0, (0xfa, 4, 0x4780_0000)),
            (f64::from(f32::MAX), (0xfa, 4, 0x7f7f_ffff)),
            (2_f64.powi(128), (0xfb, 8, 0x47f0_0000_0000_0000)),
        ] {
            assert_eq!(shortest_float(value), shortest, "{value}");
        }
        assert_eq!(
            reader(&[0xfa, 0x47, 0x80, 0x00, 0x00]).float(),
            Ok(65_536.0)
        );
        for bytes in [
            &[0xf9, 0x7c, 0x00][..],
            &[0xf9, 0xfc, 0x00],
            &[0xf9, 0x7e, 0x00],
            &[0xfa, 0x7f, 0x80, 0x00, 0x00],
            &[0xfa, 0x7f, 0xc0, 0x00, 0x00],
        ] {
            assert_eq!(reader(bytes).float(), Err(Fault::Invalid), "{bytes:?}");
        }
    }
}

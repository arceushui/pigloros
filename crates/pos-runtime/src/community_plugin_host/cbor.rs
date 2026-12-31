const UNSIGNED: u8 = 0;
const BYTES: u8 = 2;
const TEXT: u8 = 3;
const ARRAY: u8 = 4;
const TRUE: u8 = 0xf5;
const FALSE: u8 = 0xf4;

fn head(out: &mut Encoder<'_>, major: u8, value: u64) {
    let tag = major << 5;
    let bytes = value.to_be_bytes();
    let (code, width) = match value {
        0..=23 => {
            out.push(tag | bytes[7]);
            return;
        }
        24..=0xff => (0x18, 1),
        0x100..=0xffff => (0x19, 2),
        0x1_0000..=0xffff_ffff => (0x1a, 4),
        _ => (0x1b, 8),
    };
    out.push(tag | code);
    out.extend_from_slice(&bytes[8 - width..]);
}

pub(crate) fn length(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

pub fn unsigned(out: &mut Vec<u8>, value: u64) {
    Encoder::writing(out).unsigned(value);
}

pub fn boolean(out: &mut Vec<u8>, value: bool) {
    Encoder::writing(out).boolean(value);
}

pub fn text(out: &mut Vec<u8>, value: &str) {
    Encoder::writing(out).text(value);
}

pub fn bytes(out: &mut Vec<u8>, value: &[u8]) {
    Encoder::writing(out).bytes(value);
}

pub fn array(out: &mut Vec<u8>, count: usize) {
    Encoder::writing(out).array(count);
}

pub(crate) struct Encoder<'a> {
    output: Option<&'a mut Vec<u8>>,
    length: usize,
}

impl<'a> Encoder<'a> {
    const fn writing(output: &'a mut Vec<u8>) -> Self {
        Self {
            output: Some(output),
            length: 0,
        }
    }

    fn push(&mut self, byte: u8) {
        self.length += 1;
        if let Some(output) = &mut self.output {
            output.push(byte);
        }
    }

    fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.length += bytes.len();
        if let Some(output) = &mut self.output {
            output.extend_from_slice(bytes);
        }
    }

    pub(crate) fn unsigned(&mut self, value: u64) {
        head(self, UNSIGNED, value);
    }
    pub(crate) fn boolean(&mut self, value: bool) {
        self.push(if value { TRUE } else { FALSE });
    }
    pub(crate) fn text(&mut self, value: &str) {
        head(self, TEXT, length(value.len()));
        self.extend_from_slice(value.as_bytes());
    }
    pub(crate) fn bytes(&mut self, value: &[u8]) {
        head(self, BYTES, length(value.len()));
        self.extend_from_slice(value);
    }
    pub(crate) fn array(&mut self, count: usize) {
        head(self, ARRAY, length(count));
    }
}

pub(crate) fn encode_zeroizing(write: impl Fn(&mut Encoder<'_>)) -> zeroize::Zeroizing<Vec<u8>> {
    let mut counter = Encoder {
        output: None,
        length: 0,
    };
    write(&mut counter);
    let mut output = zeroize::Zeroizing::new(Vec::with_capacity(counter.length));
    write(&mut Encoder::writing(&mut output));
    output
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

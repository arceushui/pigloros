#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct JsonIntegerV1(u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("JSON integer is above 2^53")]
pub struct JsonIntegerRangeErrorV1;

impl JsonIntegerV1 {
    pub const MAX: u64 = 9_007_199_254_740_992;

    /// # Errors
    /// Returns [`JsonIntegerRangeErrorV1`] when `value` is above [`Self::MAX`].
    pub const fn new(value: u64) -> Result<Self, JsonIntegerRangeErrorV1> {
        if value <= Self::MAX {
            Ok(Self(value))
        } else {
            Err(JsonIntegerRangeErrorV1)
        }
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JsonV1 {
    Null,
    Bool(bool),
    Number(JsonIntegerV1),
    Text(String),
    Array(Vec<Self>),
    Object(Vec<(String, Self)>),
}

impl JsonV1 {
    #[must_use]
    pub fn text(value: &str) -> Self {
        Self::Text(value.to_owned())
    }

    #[must_use]
    pub fn object<const N: usize>(entries: [(&str, Self); N]) -> Self {
        Self::Object(
            entries
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect(),
        )
    }

    #[must_use]
    pub fn canonical(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    #[must_use]
    pub fn line(&self) -> Vec<u8> {
        let mut out = self.canonical();
        out.push(b'\n');
        out
    }

    #[must_use]
    pub fn parse_canonical(bytes: &[u8]) -> Option<Self> {
        serde_json::from_slice(bytes)
            .ok()
            .and_then(Self::from_json_value)
            .filter(|value| value.canonical() == bytes)
    }

    #[must_use]
    pub fn from_json_value(value: serde_json::Value) -> Option<Self> {
        match value {
            serde_json::Value::Null => Some(Self::Null),
            serde_json::Value::Bool(value) => Some(Self::Bool(value)),
            serde_json::Value::Number(value) => value
                .as_u64()
                .and_then(|integer| JsonIntegerV1::new(integer).ok())
                .map(Self::Number),
            serde_json::Value::String(value) => Some(Self::Text(value)),
            serde_json::Value::Array(items) => items
                .into_iter()
                .map(Self::from_json_value)
                .collect::<Option<Vec<_>>>()
                .map(Self::Array),
            serde_json::Value::Object(members) => members
                .into_iter()
                .map(|(key, value)| Self::from_json_value(value).map(|value| (key, value)))
                .collect::<Option<Vec<_>>>()
                .map(Self::Object),
        }
    }

    #[must_use]
    pub fn into_members<const N: usize>(self, keys: [&str; N]) -> Option<[Self; N]> {
        match self {
            Self::Object(mut entries) if entries.len() == N => keys
                .iter()
                .map(|key| {
                    entries
                        .iter()
                        .position(|(name, _)| name == key)
                        .map(|index| entries.swap_remove(index).1)
                })
                .collect::<Option<Vec<_>>>()
                .and_then(|values| values.try_into().ok()),
            Self::Null
            | Self::Bool(_)
            | Self::Number(_)
            | Self::Text(_)
            | Self::Array(_)
            | Self::Object(_) => None,
        }
    }

    #[must_use]
    pub fn into_array(self) -> Option<Vec<Self>> {
        match self {
            Self::Array(items) => Some(items),
            Self::Null | Self::Bool(_) | Self::Number(_) | Self::Text(_) | Self::Object(_) => None,
        }
    }

    #[must_use]
    pub fn into_text(self) -> Option<String> {
        match self {
            Self::Text(text) => Some(text),
            Self::Null | Self::Bool(_) | Self::Number(_) | Self::Array(_) | Self::Object(_) => None,
        }
    }

    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            Self::Null | Self::Number(_) | Self::Text(_) | Self::Array(_) | Self::Object(_) => None,
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            literal @ (Self::Null | Self::Bool(_)) => {
                out.extend_from_slice(literal_bytes(literal.as_bool()));
            }
            Self::Number(value) => write_number(*value, out),
            Self::Text(value) => write_text(value, out),
            Self::Array(items) => write_list(items.iter(), out),
            Self::Object(entries) => write_object(entries, out),
        }
    }
}

const fn literal_bytes(value: Option<bool>) -> &'static [u8] {
    match value {
        Some(true) => b"true",
        Some(false) => b"false",
        None => b"null",
    }
}

fn write_number(value: JsonIntegerV1, out: &mut Vec<u8>) {
    out.extend_from_slice(value.get().to_string().as_bytes());
}

fn write_list<'a>(items: impl Iterator<Item = &'a JsonV1>, out: &mut Vec<u8>) {
    out.push(b'[');
    for (index, item) in items.enumerate() {
        if index > 0 {
            out.push(b',');
        }
        item.write(out);
    }
    out.push(b']');
}

fn write_object(entries: &[(String, JsonV1)], out: &mut Vec<u8>) {
    let mut sorted: Vec<&(String, JsonV1)> = entries.iter().collect();
    sorted.sort_by(|left, right| left.0.encode_utf16().cmp(right.0.encode_utf16()));
    out.push(b'{');
    for (index, (key, value)) in sorted.into_iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        write_text(key, out);
        out.push(b':');
        value.write(out);
    }
    out.push(b'}');
}

fn write_text(value: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in value.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            '\r' => out.extend_from_slice(b"\\r"),
            control if control < ' ' => {
                out.extend_from_slice(format!("\\u{:04x}", u32::from(control)).as_bytes());
            }
            plain => {
                let mut buffer = [0; 4];
                out.extend_from_slice(plain.encode_utf8(&mut buffer).as_bytes());
            }
        }
    }
    out.push(b'"');
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

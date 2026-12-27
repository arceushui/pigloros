impl From<crate::strict_codec::StrictCborError> for pos_core::CoreError {
    fn from(error: crate::strict_codec::StrictCborError) -> Self {
        Self::Serialization(error.to_string())
    }
}

impl From<crate::strict_codec::StrictCborError> for crate::EvidenceError {
    fn from(_: crate::strict_codec::StrictCborError) -> Self {
        Self::InvalidConformanceReport
    }
}

pub(crate) fn identifier(value: &str, maximum_bytes: usize) -> bool {
    let Some(first) = value.bytes().next() else {
        return false;
    };
    value.len() <= maximum_bytes
        && value.is_ascii()
        && (first.is_ascii_lowercase() || first.is_ascii_digit())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'.' | b'_' | b'/' | b'-')
        })
}

pub(crate) fn member_path(
    value: &str,
    maximum_bytes: usize,
    maximum_components: usize,
    maximum_component_bytes: usize,
) -> bool {
    !value.is_empty()
        && value.len() <= maximum_bytes
        && value.is_ascii()
        && !value.starts_with('/')
        && !value.contains('\\')
        && !value.contains('\0')
        && (1..=maximum_components).contains(&value.split('/').count())
        && value.split('/').all(|component| {
            !component.is_empty()
                && component != "."
                && component != ".."
                && component.len() <= maximum_component_bytes
        })
}

pub(crate) fn media_type(value: &str, maximum_bytes: usize) -> bool {
    let Some((type_name, subtype)) = value.split_once('/') else {
        return false;
    };
    (3..=maximum_bytes).contains(&value.len())
        && !type_name.is_empty()
        && !subtype.is_empty()
        && !subtype.contains('/')
        && value.is_ascii()
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(
                    byte,
                    b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-' | b'/'
                )
        })
}

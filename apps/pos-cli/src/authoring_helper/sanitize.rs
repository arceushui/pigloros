//! Deterministic UTF-8, Markdown, HTML, Unicode, and external-URL sanitization
//! for untrusted plain-language prompts and uploaded text documents.

use super::AuthoringError;

/// Maximum UTF-8 byte length accepted for `user_text` (64 KiB).
pub(crate) const MAX_USER_TEXT_BYTES: usize = 65_536;

const STRIPPED_URL_WARNING: &str = "stripped-external-url";

const BINARY_SIGNATURES: [&[u8]; 5] = [
    b"%PDF-",
    b"PK\x03\x04",
    b"\x1f\x8b",
    b"\x7fELF",
    b"\x89PNG\r\n\x1a\n",
];

const URL_SCHEMES: [&str; 4] = ["https://", "http://", "javascript:", "data:"];

/// Sanitized user text together with deterministic validator warnings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SanitizedInput {
    pub(crate) text: String,
    pub(crate) warnings: Vec<String>,
}

/// Sanitize raw user prompt or uploaded document bytes.
///
/// Rejects oversized, empty, binary, non-UTF-8, invisible/bidi Unicode, and
/// raw HTML/SVG inputs. Neutralizes inline Markdown links, reference-style
/// links, Markdown images, angle-bracket autolinks, and bare URLs; when
/// `strict_no_urls` is `true`, any matched URL fails closed with
/// `url-disallowed`.
///
/// # Errors
/// Returns [`AuthoringError`] with a closed machine-readable error code.
pub(crate) fn sanitize_user_bytes(
    raw: &[u8],
    strict_no_urls: bool,
) -> Result<SanitizedInput, AuthoringError> {
    if raw.len() > MAX_USER_TEXT_BYTES {
        return Err(AuthoringError::new(
            "input-too-large",
            format!("user_text exceeds maximum {MAX_USER_TEXT_BYTES} UTF-8 bytes"),
        ));
    }
    if raw.contains(&0) || BINARY_SIGNATURES.iter().any(|sig| raw.starts_with(sig)) {
        return Err(AuthoringError::new(
            "binary-input-rejected",
            "binary files and NUL bytes are not accepted; provide UTF-8 text or Markdown",
        ));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| AuthoringError::new("invalid-utf8", "user_text must be valid UTF-8"))?;
    check_disallowed_unicode(text)?;
    check_raw_html(text)?;

    let (without_refs, mut stripped) = strip_reference_links(text);
    let (without_md, md_stripped) = strip_markdown_inline_links(&without_refs);
    stripped |= md_stripped;
    let (without_auto, auto_stripped) = strip_angle_autolinks(&without_md);
    stripped |= auto_stripped;
    let (cleaned, bare_stripped) = strip_bare_urls(&without_auto);
    stripped |= bare_stripped;

    if stripped && strict_no_urls {
        return Err(AuthoringError::new(
            "url-disallowed",
            "external URLs and links are disallowed when strict_no_urls is enabled",
        ));
    }
    if cleaned.trim().is_empty() {
        return Err(AuthoringError::new(
            "empty-input",
            "user_text must not be empty after sanitization",
        ));
    }

    let warnings = if stripped {
        vec![STRIPPED_URL_WARNING.to_owned()]
    } else {
        Vec::new()
    };
    Ok(SanitizedInput {
        text: cleaned,
        warnings,
    })
}

fn check_disallowed_unicode(text: &str) -> Result<(), AuthoringError> {
    for ch in text.chars() {
        if matches!(
            ch,
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{E0000}'..='\u{E007F}'
        ) {
            return Err(AuthoringError::new(
                "disallowed-unicode",
                format!(
                    "disallowed invisible or bidirectional Unicode scalar U+{:04X}",
                    ch as u32
                ),
            ));
        }
    }
    Ok(())
}

fn starts_with_scheme(text: &str) -> bool {
    URL_SCHEMES.iter().any(|scheme| {
        text.get(..scheme.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme))
    })
}

fn check_raw_html(text: &str) -> Result<(), AuthoringError> {
    for (index, &byte) in text.as_bytes().iter().enumerate() {
        if byte == b'<' {
            let rest = &text[index + 1..];
            if !starts_with_scheme(rest) {
                if let Some(first) = rest.as_bytes().first().copied() {
                    let tag_start =
                        first.is_ascii_alphabetic() || matches!(first, b'/' | b'!' | b'?');
                    if tag_start && rest.contains('>') {
                        return Err(AuthoringError::new(
                            "html-disallowed",
                            "raw HTML tags and inline SVG are not accepted",
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

fn is_reference_def_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    let Some(rest) = trimmed.strip_prefix('[') else {
        return false;
    };
    let Some((label, after)) = rest.split_once("]:") else {
        return false;
    };
    !label.is_empty() && !after.trim().is_empty()
}

fn strip_reference_links(text: &str) -> (String, bool) {
    let mut kept_lines = Vec::new();
    let mut stripped = false;
    for line in text.split('\n') {
        if is_reference_def_line(line) {
            stripped = true;
        } else {
            kept_lines.push(line);
        }
    }
    let joined = kept_lines.join("\n");
    let (rewritten, refs_stripped) = strip_bracket_pairs(&joined, '[', ']');
    (rewritten, stripped || refs_stripped)
}

fn strip_markdown_inline_links(text: &str) -> (String, bool) {
    strip_bracket_pairs(text, '(', ')')
}

fn strip_bracket_pairs(text: &str, open_dest: char, close_dest: char) -> (String, bool) {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut stripped = false;
    while let Some(pos) = rest.find('[') {
        let is_image = pos > 0 && rest.as_bytes()[pos - 1] == b'!';
        let prefix_end = if is_image { pos - 1 } else { pos };
        let after_open = &rest[pos + 1..];
        let Some(close_label) = after_open.find(']') else {
            out.push_str(rest);
            return (out, stripped);
        };
        let label = &after_open[..close_label];
        let after_label = &after_open[close_label + 1..];
        if let Some(after_dest_open) = after_label.strip_prefix(open_dest) {
            if let Some(close_pos) = after_dest_open.find(close_dest) {
                let dest = &after_dest_open[..close_pos];
                if !dest.contains('\n') && !label.contains('\n') {
                    out.push_str(&rest[..prefix_end]);
                    out.push_str(label);
                    rest = &after_dest_open[close_pos + 1..];
                    stripped = true;
                    continue;
                }
            }
        }
        out.push_str(&rest[..pos + 1]);
        rest = after_open;
    }
    out.push_str(rest);
    (out, stripped)
}

fn strip_angle_autolinks(text: &str) -> (String, bool) {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut stripped = false;
    while let Some(pos) = rest.find('<') {
        let after = &rest[pos + 1..];
        if starts_with_scheme(after) {
            if let Some(close_pos) = after.find('>') {
                out.push_str(&rest[..pos]);
                rest = &after[close_pos + 1..];
                stripped = true;
                continue;
            }
        }
        out.push_str(&rest[..pos + 1]);
        rest = after;
    }
    out.push_str(rest);
    (out, stripped)
}

fn strip_bare_urls(text: &str) -> (String, bool) {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut stripped = false;
    while let Some(ch) = rest.chars().next() {
        if starts_with_scheme(rest) {
            let url_len = rest
                .find(|delim: char| {
                    delim.is_whitespace() || matches!(delim, ')' | ']' | '>' | '"' | '\'')
                })
                .unwrap_or(rest.len());
            rest = &rest[url_len..];
            stripped = true;
            continue;
        }
        out.push(ch);
        rest = &rest[ch.len_utf8()..];
    }
    (out, stripped)
}

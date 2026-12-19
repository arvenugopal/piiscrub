//! # piiscrub
//!
//! Detect and redact personally identifiable information (PII) in text before
//! it is sent to an LLM, written to a log, or passed between agents.
//!
//! Detection is regex-based, with checksum validation (Luhn for payment cards,
//! Verhoeff for Aadhaar numbers) to cut false positives.
//!
//! ```
//! let clean = piiscrub::redact("Mail alice@example.com or call +91 98765 43210");
//! assert_eq!(clean, "Mail [EMAIL] or call [PHONE]");
//! ```

use regex::Regex;
use std::fmt;
use std::sync::OnceLock;

/// The category of PII that was detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Email,
    Phone,
    Aadhaar,
    Pan,
    CreditCard,
    Ipv4,
    Gstin,
    Ifsc,
}

impl Kind {
    /// Every supported kind, in a stable order.
    pub const ALL: [Kind; 8] = [
        Kind::Email,
        Kind::Phone,
        Kind::Aadhaar,
        Kind::Pan,
        Kind::CreditCard,
        Kind::Ipv4,
        Kind::Gstin,
        Kind::Ifsc,
    ];

    /// The label used in redacted output, e.g. `EMAIL`.
    pub fn label(self) -> &'static str {
        match self {
            Kind::Email => "EMAIL",
            Kind::Phone => "PHONE",
            Kind::Aadhaar => "AADHAAR",
            Kind::Pan => "PAN",
            Kind::CreditCard => "CREDIT_CARD",
            Kind::Ipv4 => "IPV4",
            Kind::Gstin => "GSTIN",
            Kind::Ifsc => "IFSC",
        }
    }

    /// Parse a kind from a user-supplied name (case-insensitive).
    pub fn from_name(name: &str) -> Option<Kind> {
        match name.trim().to_ascii_lowercase().as_str() {
            "email" => Some(Kind::Email),
            "phone" => Some(Kind::Phone),
            "aadhaar" | "aadhar" => Some(Kind::Aadhaar),
            "pan" => Some(Kind::Pan),
            "card" | "credit_card" | "creditcard" => Some(Kind::CreditCard),
            "ip" | "ipv4" => Some(Kind::Ipv4),
            "gstin" | "gst" => Some(Kind::Gstin),
            "ifsc" => Some(Kind::Ifsc),
            _ => None,
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// A single piece of PII found in the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding<'a> {
    pub kind: Kind,
    /// Byte offset of the start of the match.
    pub start: usize,
    /// Byte offset one past the end of the match.
    pub end: usize,
    /// The matched text.
    pub text: &'a str,
}

/// How detected PII is replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Style {
    /// Replace with a label such as `[EMAIL]`.
    #[default]
    Label,
    /// Replace letters and digits with `*`, keeping separators and length.
    Mask,
}

/// Options for [`redact_with`].
#[derive(Debug, Clone)]
pub struct Options {
    pub style: Style,
    pub kinds: Vec<Kind>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            style: Style::Label,
            kinds: Kind::ALL.to_vec(),
        }
    }
}

struct Detector {
    kind: Kind,
    re: Regex,
    validate: Option<fn(&str) -> bool>,
}

fn detectors() -> &'static [Detector] {
    static CELL: OnceLock<Vec<Detector>> = OnceLock::new();
    CELL.get_or_init(|| {
        let build = |kind, pattern: &str, validate| Detector {
            kind,
            re: Regex::new(pattern).expect("built-in pattern is valid"),
            validate,
        };
        vec![
            build(
                Kind::Email,
                r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
                None,
            ),
            build(
                Kind::Phone,
                // Indian mobile (optionally +91) or an international +CC number.
                r"(?:(?:\+91[ -]?)?\b[6-9]\d{4}[ -]?\d{5}\b|\+\d{1,3}[ -]?\d{2,4}[ -]?\d{3,4}[ -]?\d{3,4}\b)",
                None,
            ),
            build(
                Kind::Aadhaar,
                r"\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b",
                Some(verhoeff_valid),
            ),
            build(Kind::Pan, r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", None),
            build(
                Kind::CreditCard,
                r"\b\d(?:[ -]?\d){12,18}\b",
                Some(luhn_valid),
            ),
            build(
                Kind::Ipv4,
                r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b",
                None,
            ),
            build(
                Kind::Gstin,
                r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b",
                Some(gstin_valid),
            ),
            build(Kind::Ifsc, r"\b[A-Z]{4}0[A-Z0-9]{6}\b", None),
        ]
    })
}

/// Luhn checksum, used for payment card numbers.
fn luhn_valid(s: &str) -> bool {
    let digits: Vec<u32> = s.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            if i % 2 == 1 {
                let doubled = d * 2;
                if doubled > 9 {
                    doubled - 9
                } else {
                    doubled
                }
            } else {
                d
            }
        })
        .sum();
    sum % 10 == 0
}

const VERHOEFF_D: [[u8; 10]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

const VERHOEFF_P: [[u8; 10]; 8] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

/// Verhoeff checksum, used by Aadhaar numbers (12 digits).
fn verhoeff_valid(s: &str) -> bool {
    let digits: Vec<u8> = s
        .chars()
        .filter_map(|c| c.to_digit(10).map(|d| d as u8))
        .collect();
    if digits.len() != 12 {
        return false;
    }
    let mut c = 0u8;
    for (i, &d) in digits.iter().rev().enumerate() {
        c = VERHOEFF_D[c as usize][VERHOEFF_P[i % 8][d as usize] as usize];
    }
    c == 0
}

/// GSTIN checksum (base-36 weighted sum), used by Indian GST registration numbers.
fn gstin_valid(s: &str) -> bool {
    const CHARS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let bytes = s.as_bytes();
    if bytes.len() != 15 {
        return false;
    }
    let mut sum = 0usize;
    for (i, &b) in bytes[..14].iter().enumerate() {
        let Some(value) = CHARS.iter().position(|&c| c == b) else {
            return false;
        };
        let product = value * if i % 2 == 0 { 1 } else { 2 };
        sum += product / 36 + product % 36;
    }
    CHARS[(36 - sum % 36) % 36] == bytes[14]
}

/// Find all PII of the given kinds. Overlapping matches are resolved by
/// keeping the earliest and then the longest one.
pub fn detect_with<'a>(text: &'a str, kinds: &[Kind]) -> Vec<Finding<'a>> {
    let mut all = Vec::new();
    for det in detectors().iter().filter(|d| kinds.contains(&d.kind)) {
        for m in det.re.find_iter(text) {
            let matched = m.as_str();
            if det.validate.map_or(true, |check| check(matched)) {
                all.push(Finding {
                    kind: det.kind,
                    start: m.start(),
                    end: m.end(),
                    text: matched,
                });
            }
        }
    }
    all.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));

    let mut kept = Vec::with_capacity(all.len());
    let mut last_end = 0;
    for f in all {
        if f.start >= last_end {
            last_end = f.end;
            kept.push(f);
        }
    }
    kept
}

/// Find all supported kinds of PII in `text`.
pub fn detect(text: &str) -> Vec<Finding<'_>> {
    detect_with(text, &Kind::ALL)
}

/// Redact PII using custom [`Options`].
pub fn redact_with(text: &str, opts: &Options) -> String {
    let findings = detect_with(text, &opts.kinds);
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for f in &findings {
        out.push_str(&text[cursor..f.start]);
        match opts.style {
            Style::Label => {
                out.push('[');
                out.push_str(f.kind.label());
                out.push(']');
            }
            Style::Mask => {
                out.extend(
                    f.text
                        .chars()
                        .map(|c| if c.is_alphanumeric() { '*' } else { c }),
                )
            }
        }
        cursor = f.end;
    }
    out.push_str(&text[cursor..]);
    out
}

/// Redact all supported PII, replacing each match with a label like `[EMAIL]`.
pub fn redact(text: &str) -> String {
    redact_with(text, &Options::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds_of(text: &str) -> Vec<Kind> {
        detect(text).iter().map(|f| f.kind).collect()
    }

    #[test]
    fn redacts_email() {
        assert_eq!(
            redact("Contact alice@example.com now"),
            "Contact [EMAIL] now"
        );
    }

    #[test]
    fn detects_indian_and_international_phones() {
        assert_eq!(kinds_of("call 9876543210"), vec![Kind::Phone]);
        assert_eq!(kinds_of("call +91 98765 43210"), vec![Kind::Phone]);
        assert_eq!(kinds_of("call +44 20 7946 0958"), vec![Kind::Phone]);
        assert!(kinds_of("order 1234567890").is_empty());
    }

    #[test]
    fn aadhaar_requires_valid_checksum() {
        assert_eq!(kinds_of("id 2345 6789 0124"), vec![Kind::Aadhaar]);
        assert_eq!(kinds_of("id 234567890124"), vec![Kind::Aadhaar]);
        assert!(kinds_of("id 2345 6789 0125").is_empty());
    }

    #[test]
    fn detects_pan() {
        assert_eq!(kinds_of("PAN ABCDE1234F"), vec![Kind::Pan]);
        assert!(kinds_of("PAN ABCD1234F").is_empty());
    }

    #[test]
    fn card_requires_valid_luhn() {
        assert_eq!(kinds_of("card 4111 1111 1111 1111"), vec![Kind::CreditCard]);
        assert_eq!(kinds_of("card 4111-1111-1111-1111"), vec![Kind::CreditCard]);
        assert!(kinds_of("card 4111 1111 1111 1112").is_empty());
    }

    #[test]
    fn gstin_requires_valid_checksum() {
        assert_eq!(kinds_of("GST 27AAPFU0939F1ZV"), vec![Kind::Gstin]);
        assert_eq!(kinds_of("GST 27ABCDE1234F1Z0"), vec![Kind::Gstin]);
        assert!(kinds_of("GST 27AAPFU0939F1ZW").is_empty());
    }

    #[test]
    fn detects_ifsc() {
        assert_eq!(kinds_of("IFSC SBIN0001234"), vec![Kind::Ifsc]);
        assert!(kinds_of("IFSC SBIN1001234").is_empty());
    }

    #[test]
    fn detects_ipv4() {
        assert_eq!(kinds_of("host 10.0.0.1"), vec![Kind::Ipv4]);
        assert!(kinds_of("host 999.1.1.1").is_empty());
    }

    #[test]
    fn mask_style_keeps_shape() {
        let opts = Options {
            style: Style::Mask,
            ..Options::default()
        };
        assert_eq!(redact_with("bob@example.com", &opts), "***@*******.***");
    }

    #[test]
    fn only_selected_kinds_are_redacted() {
        let opts = Options {
            kinds: vec![Kind::Email],
            ..Options::default()
        };
        assert_eq!(
            redact_with("a@b.co from 10.0.0.1", &opts),
            "[EMAIL] from 10.0.0.1"
        );
    }

    #[test]
    fn text_without_pii_is_unchanged() {
        let s = "The quick brown fox jumps over the lazy dog. Total: 42.";
        assert_eq!(redact(s), s);
    }

    #[test]
    fn handles_unicode_offsets() {
        let s = "नमस्ते alice@example.com ধন্যবাদ";
        assert_eq!(redact(s), "नमस्ते [EMAIL] ধন্যবাদ");
    }

    #[test]
    fn longer_match_wins_on_overlap() {
        // A valid card number must not be reported as a 12-digit Aadhaar prefix.
        assert_eq!(kinds_of("4111 1111 1111 1111"), vec![Kind::CreditCard]);
    }

    #[test]
    fn multiple_findings_in_order() {
        let found = detect("a@b.co then 10.0.0.1");
        assert_eq!(found.len(), 2);
        assert!(found[0].start < found[1].start);
    }
}

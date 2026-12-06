//! # piiscrub
//!
//! Detect and redact personally identifiable information (PII) in text before
//! it is sent to an LLM, written to a log, or passed between agents.
//!
//! Detection is regex-based, with checksum validation (Luhn for payment cards,
//! Verhoeff for Aadhaar numbers, the GST checksum for GSTINs) to cut false
//! positives.
//!
//! ```
//! let clean = piiscrub::redact("Mail alice@example.com or call +91 98765 43210");
//! assert_eq!(clean, "Mail [EMAIL] or call [PHONE]");
//! ```
//!
//! Reversible tokenization replaces each value with a stable placeholder and
//! keeps the originals in a [`Vault`], so a model's answer can be restored:
//!
//! ```
//! let mut vault = piiscrub::Vault::new();
//! let safe = vault.tokenize("Mail alice@example.com, cc alice@example.com");
//! assert_eq!(safe, "Mail [EMAIL_1], cc [EMAIL_1]");
//! assert_eq!(vault.restore("Sent to [EMAIL_1]"), "Sent to alice@example.com");
//! ```

use regex::Regex;
use std::collections::HashMap;
use std::fmt;
use std::io::{self, BufRead, Write};
use std::net::Ipv6Addr;
use std::str::FromStr;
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
    Passport,
    Ipv6,
}

impl Kind {
    /// Every supported kind, in a stable order.
    pub const ALL: [Kind; 10] = [
        Kind::Email,
        Kind::Phone,
        Kind::Aadhaar,
        Kind::Pan,
        Kind::CreditCard,
        Kind::Ipv4,
        Kind::Gstin,
        Kind::Ifsc,
        Kind::Passport,
        Kind::Ipv6,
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
            Kind::Passport => "PASSPORT",
            Kind::Ipv6 => "IPV6",
        }
    }

    /// Parse a kind from a user-supplied name (case-insensitive).
    ///
    /// `ip` selects both [`Kind::Ipv4`] and [`Kind::Ipv6`]; use
    /// [`Kind::parse_list`] to get that behaviour.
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
            "passport" => Some(Kind::Passport),
            "ipv6" => Some(Kind::Ipv6),
            _ => None,
        }
    }

    /// Parse a comma-separated list such as `email,ip,card`.
    ///
    /// `ip` expands to both IPv4 and IPv6. Returns the unknown name on error.
    pub fn parse_list(list: &str) -> Result<Vec<Kind>, String> {
        let mut kinds = Vec::new();
        for name in list.split(',') {
            let found = Kind::from_name(name).ok_or_else(|| name.trim().to_string())?;
            kinds.push(found);
            if name.trim().eq_ignore_ascii_case("ip") {
                kinds.push(Kind::Ipv6);
            }
        }
        kinds.dedup();
        Ok(kinds)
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

enum Matcher {
    /// A regex, plus an optional check (such as a checksum) on each match.
    Regex(Regex, Option<fn(&str) -> bool>),
    /// A hand-written scanner returning `(start, end)` byte ranges.
    Scan(fn(&str) -> Vec<(usize, usize)>),
}

struct Detector {
    kind: Kind,
    matcher: Matcher,
}

// Invariant relied on by the streaming functions: no detector can match a
// newline, so splitting input into lines never changes what is found.
fn detectors() -> &'static [Detector] {
    static CELL: OnceLock<Vec<Detector>> = OnceLock::new();
    CELL.get_or_init(|| {
        let build = |kind, pattern: &str, validate| Detector {
            kind,
            matcher: Matcher::Regex(
                Regex::new(pattern).expect("built-in pattern is valid"),
                validate,
            ),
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
            build(
                Kind::Passport,
                // Indian passport: a letter (never Q, X or Z) then 7 digits,
                // the first and last of which are not zero.
                r"\b[A-PR-WY][1-9]\d{5}[1-9]\b",
                None,
            ),
            Detector {
                kind: Kind::Ipv6,
                matcher: Matcher::Scan(scan_ipv6),
            },
        ]
    })
}

/// Find IPv6 addresses. A regex alone either misses `::1` (no word boundary
/// before `:`) or accepts junk, so this finds runs of hex digits, colons and
/// dots and lets the standard library decide what is a valid address.
fn scan_ipv6(text: &str) -> Vec<(usize, usize)> {
    static RUN: OnceLock<Regex> = OnceLock::new();
    let run = RUN.get_or_init(|| Regex::new(r"[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*").expect("valid"));
    let bytes = text.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';

    let mut out = Vec::new();
    for m in run.find_iter(text) {
        let start = m.start();
        let mut end = m.end();
        // Text such as `std::fmt` or `0x1f:` must not yield an address.
        if start > 0 && is_word(bytes[start - 1]) {
            continue;
        }
        if end < bytes.len() && is_word(bytes[end]) {
            continue;
        }
        // Drop sentence punctuation: "at fe80::1." or "addr fe80::1:" .
        while end > start && bytes[end - 1] == b'.' {
            end -= 1;
        }
        if end - start >= 2 && bytes[end - 1] == b':' && bytes[end - 2] != b':' {
            end -= 1;
        }
        let candidate = &text[start..end];
        if candidate.matches(':').count() < 2 || Ipv6Addr::from_str(candidate).is_err() {
            continue;
        }
        // Short compressed forms like `a::b` are usually code, not addresses.
        let hex_digits = candidate.bytes().filter(u8::is_ascii_hexdigit).count();
        if candidate.contains("::") && hex_digits < 3 && candidate != "::1" {
            continue;
        }
        out.push((start, end));
    }
    out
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
        let mut push = |start: usize, end: usize| {
            all.push(Finding {
                kind: det.kind,
                start,
                end,
                text: &text[start..end],
            })
        };
        match &det.matcher {
            Matcher::Regex(re, validate) => {
                for m in re.find_iter(text) {
                    if validate.map_or(true, |check| check(m.as_str())) {
                        push(m.start(), m.end());
                    }
                }
            }
            Matcher::Scan(scan) => {
                for (start, end) in scan(text) {
                    push(start, end);
                }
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

/// Rebuild `text`, passing each finding to `replace` to produce its replacement.
fn replace_findings(
    text: &str,
    kinds: &[Kind],
    mut replace: impl FnMut(&Finding, &mut String),
) -> String {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for f in &detect_with(text, kinds) {
        out.push_str(&text[cursor..f.start]);
        replace(f, &mut out);
        cursor = f.end;
    }
    out.push_str(&text[cursor..]);
    out
}

/// Redact PII using custom [`Options`].
pub fn redact_with(text: &str, opts: &Options) -> String {
    replace_findings(text, &opts.kinds, |f, out| match opts.style {
        Style::Label => {
            out.push('[');
            out.push_str(f.kind.label());
            out.push(']');
        }
        Style::Mask => out.extend(
            f.text
                .chars()
                .map(|c| if c.is_alphanumeric() { '*' } else { c }),
        ),
    })
}

/// Redact all supported PII, replacing each match with a label like `[EMAIL]`.
pub fn redact(text: &str) -> String {
    redact_with(text, &Options::default())
}

/// Stores the originals behind reversible tokens such as `[EMAIL_1]`.
///
/// The same value always gets the same token, across calls on one vault, so
/// a model can still tell that two mentions refer to the same thing.
#[derive(Debug, Clone, Default)]
pub struct Vault {
    /// `(token, original)` in the order tokens were issued.
    entries: Vec<(String, String)>,
    by_value: HashMap<(Kind, String), usize>,
    by_token: HashMap<String, usize>,
    counters: HashMap<Kind, usize>,
}

impl Vault {
    /// An empty vault.
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace every supported kind of PII with a token.
    pub fn tokenize(&mut self, text: &str) -> String {
        self.tokenize_with(text, &Kind::ALL)
    }

    /// Replace PII of the given kinds with tokens, recording the originals.
    pub fn tokenize_with(&mut self, text: &str, kinds: &[Kind]) -> String {
        replace_findings(text, kinds, |f, out| {
            let token = self.token_for(f.kind, f.text);
            out.push_str(&token);
        })
    }

    fn token_for(&mut self, kind: Kind, value: &str) -> String {
        let key = (kind, value.to_string());
        if let Some(&i) = self.by_value.get(&key) {
            return self.entries[i].0.clone();
        }
        let n = self.counters.entry(kind).or_insert(0);
        *n += 1;
        let token = format!("[{}_{}]", kind.label(), n);
        self.insert(kind, token.clone(), value.to_string());
        token
    }

    fn insert(&mut self, kind: Kind, token: String, original: String) {
        let i = self.entries.len();
        self.by_value.insert((kind, original.clone()), i);
        self.by_token.insert(token.clone(), i);
        self.entries.push((token, original));
    }

    /// Put the original values back. Unknown tokens are left as they are.
    pub fn restore(&self, text: &str) -> String {
        token_regex()
            .replace_all(text, |caps: &regex::Captures| {
                match self.by_token.get(&caps[0]) {
                    Some(&i) => self.entries[i].1.clone(),
                    None => caps[0].to_string(),
                }
            })
            .into_owned()
    }

    /// The original value behind `token`, e.g. `vault.get("[EMAIL_1]")`.
    pub fn get(&self, token: &str) -> Option<&str> {
        self.by_token
            .get(token)
            .map(|&i| self.entries[i].1.as_str())
    }

    /// `(token, original)` pairs in the order they were issued.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries.iter().map(|(t, o)| (t.as_str(), o.as_str()))
    }

    /// Number of stored values.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True if no values are stored.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Serialize as tab-separated `token<TAB>original` lines. Backslashes,
    /// tabs and newlines in values are escaped as `\\`, `\t` and `\n`.
    pub fn to_tsv(&self) -> String {
        let mut out = String::new();
        for (token, original) in &self.entries {
            out.push_str(token);
            out.push('\t');
            for c in original.chars() {
                match c {
                    '\\' => out.push_str("\\\\"),
                    '\t' => out.push_str("\\t"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    c => out.push(c),
                }
            }
            out.push('\n');
        }
        out
    }

    /// Load a vault written by [`Vault::to_tsv`]. New tokens continue the
    /// numbering, so a vault can be reused across runs.
    pub fn from_tsv(tsv: &str) -> Result<Vault, String> {
        let mut vault = Vault::new();
        for (n, line) in tsv.lines().enumerate() {
            if line.is_empty() {
                continue;
            }
            let bad = || format!("vault line {}: malformed entry", n + 1);
            let (token, escaped) = line.split_once('\t').ok_or_else(bad)?;
            let caps = token_regex().captures(token).ok_or_else(bad)?;
            if caps[0].len() != token.len() {
                return Err(bad());
            }
            let kind = Kind::ALL
                .into_iter()
                .find(|k| k.label() == &caps[1])
                .ok_or_else(bad)?;
            let number: usize = caps[2].parse().map_err(|_| bad())?;
            let mut original = String::with_capacity(escaped.len());
            let mut chars = escaped.chars();
            while let Some(c) = chars.next() {
                if c != '\\' {
                    original.push(c);
                    continue;
                }
                match chars.next() {
                    Some('\\') => original.push('\\'),
                    Some('t') => original.push('\t'),
                    Some('n') => original.push('\n'),
                    Some('r') => original.push('\r'),
                    _ => return Err(bad()),
                }
            }
            let counter = vault.counters.entry(kind).or_insert(0);
            *counter = (*counter).max(number);
            vault.insert(kind, token.to_string(), original);
        }
        Ok(vault)
    }
}

/// Matches tokens like `[EMAIL_12]` or `[CREDIT_CARD_3]` as a whole, so that
/// `[EMAIL_1]` is never mistaken for the start of `[EMAIL_10]`.
fn token_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\[([A-Z][A-Z0-9_]*)_([1-9][0-9]*)\]").expect("valid"))
}

/// Run `per_line` on each line of `input`, writing the results to `output`.
/// Lines keep their endings (`\n` or `\r\n`), and a missing final newline
/// stays missing. Memory use is bounded by the longest line.
fn for_each_line<R: BufRead, W: Write>(
    mut input: R,
    mut output: W,
    mut per_line: impl FnMut(&str, usize, &mut W) -> io::Result<()>,
) -> io::Result<()> {
    let mut line = String::new();
    let mut offset = 0;
    loop {
        line.clear();
        if input.read_line(&mut line)? == 0 {
            break;
        }
        per_line(&line, offset, &mut output)?;
        offset += line.len();
    }
    output.flush()
}

/// Redact a stream line by line, so arbitrarily large inputs can be processed
/// with constant memory. Gives the same output as [`redact_with`] on the whole
/// text, because no detector matches across a newline.
pub fn redact_stream<R: BufRead, W: Write>(input: R, output: W, opts: &Options) -> io::Result<()> {
    for_each_line(input, output, |line, _, out| {
        out.write_all(redact_with(line, opts).as_bytes())
    })
}

/// Tokenize a stream line by line into `vault`. See [`redact_stream`].
pub fn tokenize_stream<R: BufRead, W: Write>(
    input: R,
    output: W,
    kinds: &[Kind],
    vault: &mut Vault,
) -> io::Result<()> {
    for_each_line(input, output, |line, _, out| {
        out.write_all(vault.tokenize_with(line, kinds).as_bytes())
    })
}

/// Restore tokens in a stream line by line. See [`redact_stream`].
pub fn restore_stream<R: BufRead, W: Write>(input: R, output: W, vault: &Vault) -> io::Result<()> {
    for_each_line(input, output, |line, _, out| {
        out.write_all(vault.restore(line).as_bytes())
    })
}

/// Detect PII in a stream line by line, calling `on_finding` with each kind
/// and its byte range in the whole stream. Returns the number of findings.
pub fn detect_stream<R: BufRead>(
    input: R,
    kinds: &[Kind],
    mut on_finding: impl FnMut(Kind, usize, usize) -> io::Result<()>,
) -> io::Result<usize> {
    let mut count = 0;
    for_each_line(input, io::sink(), |line, offset, _| {
        for f in detect_with(line, kinds) {
            count += 1;
            on_finding(f.kind, offset + f.start, offset + f.end)?;
        }
        Ok(())
    })?;
    Ok(count)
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
    fn detects_passport() {
        assert_eq!(kinds_of("passport J8369854"), vec![Kind::Passport]);
        assert_eq!(kinds_of("passport A1234567."), vec![Kind::Passport]);
        // Q, X and Z are never issued; leading or trailing zero is invalid.
        assert!(kinds_of("ref Q1234567").is_empty());
        assert!(kinds_of("ref A0234567").is_empty());
        assert!(kinds_of("ref A1234560").is_empty());
        // Wrong length, or part of a longer token.
        assert!(kinds_of("ref A123456").is_empty());
        assert!(kinds_of("ref A12345678").is_empty());
        assert!(kinds_of("ref BA1234567").is_empty());
        assert!(kinds_of("sku-A1234567x").is_empty());
    }

    #[test]
    fn passport_does_not_fire_inside_other_ids() {
        assert_eq!(kinds_of("PAN ABCDE1234F"), vec![Kind::Pan]);
        assert_eq!(kinds_of("GST 27AAPFU0939F1ZV"), vec![Kind::Gstin]);
        assert_eq!(kinds_of("IFSC SBIN0001234"), vec![Kind::Ifsc]);
    }

    #[test]
    fn detects_ipv4() {
        assert_eq!(kinds_of("host 10.0.0.1"), vec![Kind::Ipv4]);
        assert!(kinds_of("host 999.1.1.1").is_empty());
    }

    #[test]
    fn detects_ipv6() {
        for addr in [
            "2001:db8:85a3::8a2e:370:7334",
            "2001:0db8:0000:0000:0000:ff00:0042:8329",
            "fe80::1",
            "::1",
            "::ffff:192.0.2.128",
            "2001:db8::",
        ] {
            let text = format!("host {addr} up");
            let found = detect(&text);
            assert_eq!(found.len(), 1, "{addr}");
            assert_eq!(found[0].kind, Kind::Ipv6, "{addr}");
            assert_eq!(found[0].text, addr);
        }
    }

    #[test]
    fn ipv6_trims_sentence_punctuation() {
        assert_eq!(redact("reach fe80::1."), "reach [IPV6].");
        assert_eq!(redact("addr fe80::1: down"), "addr [IPV6]: down");
        assert_eq!(redact("(2001:db8::1)"), "([IPV6])");
    }

    #[test]
    fn ipv6_ignores_look_alikes() {
        assert!(kinds_of("at 12:30:45 today").is_empty());
        assert!(kinds_of("mac 00:1A:2B:3C:4D:5E").is_empty());
        assert!(kinds_of("use std::fmt::Display;").is_empty());
        assert!(kinds_of("call a::b now").is_empty());
        assert!(kinds_of("ratio 1:2:3").is_empty());
        assert!(kinds_of("hash deadbeef::cafe0x").is_empty());
    }

    #[test]
    fn ip_name_selects_both_versions() {
        assert_eq!(
            Kind::parse_list("ip").unwrap(),
            vec![Kind::Ipv4, Kind::Ipv6]
        );
        assert_eq!(
            Kind::parse_list("email, ipv6").unwrap(),
            vec![Kind::Email, Kind::Ipv6]
        );
        assert_eq!(Kind::parse_list("email,nope"), Err("nope".to_string()));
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

    #[test]
    fn tokens_are_stable_and_numbered_per_kind() {
        let mut vault = Vault::new();
        let out = vault.tokenize("a@x.io, b@x.io, a@x.io, card 4111 1111 1111 1111");
        assert_eq!(out, "[EMAIL_1], [EMAIL_2], [EMAIL_1], card [CREDIT_CARD_1]");
        // Numbering continues across calls on the same vault.
        assert_eq!(
            vault.tokenize("c@x.io and b@x.io"),
            "[EMAIL_3] and [EMAIL_2]"
        );
        assert_eq!(vault.len(), 4);
        assert_eq!(vault.get("[EMAIL_2]"), Some("b@x.io"));
    }

    #[test]
    fn restore_round_trips() {
        let text = "Mail ravi@example.com, PAN ABCDE1234F, card 4111 1111 1111 1111, host ::1.";
        let mut vault = Vault::new();
        let safe = vault.tokenize(text);
        assert!(!safe.contains("ravi@"));
        assert_eq!(vault.restore(&safe), text);
    }

    #[test]
    fn restore_does_not_confuse_token_prefixes() {
        let mut vault = Vault::new();
        let emails: Vec<String> = (1..=10).map(|i| format!("u{i}@x.io")).collect();
        let safe = vault.tokenize(&emails.join(" "));
        assert!(safe.ends_with("[EMAIL_10]"));
        assert_eq!(vault.restore("[EMAIL_10] [EMAIL_1]"), "u10@x.io u1@x.io");
        // Unknown tokens and look-alikes are left alone.
        assert_eq!(
            vault.restore("[EMAIL_99] [EMAIL] [email_1]"),
            "[EMAIL_99] [EMAIL] [email_1]"
        );
    }

    #[test]
    fn vault_tsv_round_trips_and_continues_numbering() {
        let mut vault = Vault::new();
        vault.tokenize("a@x.io 4111 1111 1111 1111");
        vault.insert(
            Kind::Email,
            "[EMAIL_2]".into(),
            "odd\tvalue\\with\nbreaks".into(),
        );
        let tsv = vault.to_tsv();
        let mut loaded = Vault::from_tsv(&tsv).unwrap();
        assert_eq!(
            loaded.iter().collect::<Vec<_>>(),
            vault.iter().collect::<Vec<_>>()
        );
        assert_eq!(loaded.tokenize("z@x.io"), "[EMAIL_3]");
        assert_eq!(loaded.tokenize("a@x.io"), "[EMAIL_1]");
        assert!(Vault::from_tsv("garbage line").is_err());
        assert!(Vault::from_tsv("[NOPE_1]\tx").is_err());
    }

    const MULTILINE: &str = "Mail ravi@example.com\r\nmobile +91 98765 43210\n\nhost fe80::1, card 4111 1111 1111 1111\nno newline at end 10.0.0.1";

    #[test]
    fn streaming_matches_whole_text() {
        for opts in [
            Options::default(),
            Options {
                style: Style::Mask,
                ..Options::default()
            },
        ] {
            let mut out = Vec::new();
            redact_stream(MULTILINE.as_bytes(), &mut out, &opts).unwrap();
            assert_eq!(
                String::from_utf8(out).unwrap(),
                redact_with(MULTILINE, &opts)
            );
        }
    }

    #[test]
    fn stream_detection_reports_global_offsets() {
        let mut streamed = Vec::new();
        let n = detect_stream(MULTILINE.as_bytes(), &Kind::ALL, |k, s, e| {
            streamed.push((k, s, e));
            Ok(())
        })
        .unwrap();
        let whole: Vec<_> = detect(MULTILINE)
            .iter()
            .map(|f| (f.kind, f.start, f.end))
            .collect();
        assert_eq!(n, whole.len());
        assert_eq!(streamed, whole);
    }

    #[test]
    fn stream_tokenize_and_restore_round_trip() {
        let mut vault = Vault::new();
        let mut safe = Vec::new();
        tokenize_stream(MULTILINE.as_bytes(), &mut safe, &Kind::ALL, &mut vault).unwrap();
        let mut back = Vec::new();
        restore_stream(safe.as_slice(), &mut back, &vault).unwrap();
        assert_eq!(String::from_utf8(back).unwrap(), MULTILINE);
    }
}

//! Python bindings for piiscrub.
//!
//! Offsets returned to Python count characters (code points), matching how
//! Python indexes `str`, not bytes as in the Rust API.

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use scrub::{Kind, Options, Style};

fn parse_kinds(kinds: Option<Vec<String>>) -> PyResult<Vec<Kind>> {
    match kinds {
        None => Ok(Kind::ALL.to_vec()),
        Some(names) => Kind::parse_list(&names.join(","))
            .map_err(|name| PyValueError::new_err(format!("unknown kind: {name}"))),
    }
}

/// Redact PII, replacing each match with a label such as ``[EMAIL]``.
///
/// With ``mask=True``, letters and digits are replaced with ``*`` instead.
/// ``kinds`` limits detection to names like ``["email", "ip"]``.
#[pyfunction]
#[pyo3(signature = (text, *, mask = false, kinds = None))]
fn redact(py: Python<'_>, text: &str, mask: bool, kinds: Option<Vec<String>>) -> PyResult<String> {
    let opts = Options {
        style: if mask { Style::Mask } else { Style::Label },
        kinds: parse_kinds(kinds)?,
    };
    Ok(py.detach(|| scrub::redact_with(text, &opts)))
}

/// Find PII without changing the text.
///
/// Returns a list of ``(kind, start, end, text)`` tuples, where ``start``
/// and ``end`` are character offsets: ``text[start:end]`` is the match.
#[pyfunction]
#[pyo3(signature = (text, *, kinds = None))]
fn detect(
    py: Python<'_>,
    text: &str,
    kinds: Option<Vec<String>>,
) -> PyResult<Vec<(&'static str, usize, usize, String)>> {
    let kinds = parse_kinds(kinds)?;
    Ok(py.detach(|| {
        let findings = scrub::detect_with(text, &kinds);
        // Convert byte offsets to character offsets in one pass.
        let mut out = Vec::with_capacity(findings.len());
        let mut chars = 0;
        let mut byte = 0;
        for f in findings {
            chars += text[byte..f.start].chars().count();
            let start = chars;
            chars += f.text.chars().count();
            byte = f.end;
            out.push((f.kind.label(), start, chars, f.text.to_string()));
        }
        out
    }))
}

/// Holds the originals behind reversible tokens such as ``[EMAIL_1]``.
///
/// The same value always gets the same token, so a model can still tell
/// two mentions apart, and ``restore`` puts the originals back afterwards.
#[pyclass(module = "piiscrub")]
#[derive(Default)]
struct Vault {
    inner: scrub::Vault,
}

#[pymethods]
impl Vault {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    /// Replace PII with tokens and remember the originals.
    #[pyo3(signature = (text, *, kinds = None))]
    fn tokenize(&mut self, text: &str, kinds: Option<Vec<String>>) -> PyResult<String> {
        let kinds = parse_kinds(kinds)?;
        Ok(self.inner.tokenize_with(text, &kinds))
    }

    /// Replace known tokens with their original values.
    fn restore(&self, text: &str) -> String {
        self.inner.restore(text)
    }

    /// The original value behind ``token``, or ``None``.
    fn get(&self, token: &str) -> Option<String> {
        self.inner.get(token).map(str::to_string)
    }

    /// ``(token, original)`` pairs in the order they were issued.
    fn items(&self) -> Vec<(String, String)> {
        self.inner
            .iter()
            .map(|(t, o)| (t.to_string(), o.to_string()))
            .collect()
    }

    /// Serialize to tab-separated text (``token<TAB>original`` per line).
    fn to_tsv(&self) -> String {
        self.inner.to_tsv()
    }

    /// Load a vault saved with ``to_tsv`` or by the ``piiscrub`` CLI.
    #[staticmethod]
    fn from_tsv(tsv: &str) -> PyResult<Self> {
        scrub::Vault::from_tsv(tsv)
            .map(|inner| Self { inner })
            .map_err(PyValueError::new_err)
    }

    fn __len__(&self) -> usize {
        self.inner.len()
    }

    fn __repr__(&self) -> String {
        format!("<piiscrub.Vault with {} values>", self.inner.len())
    }
}

#[pymodule]
fn piiscrub(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(redact, m)?)?;
    m.add_function(wrap_pyfunction!(detect, m)?)?;
    m.add_class::<Vault>()?;
    let kinds: Vec<&str> = Kind::ALL.iter().map(|k| k.label()).collect();
    m.add("KINDS", kinds)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}

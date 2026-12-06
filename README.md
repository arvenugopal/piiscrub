# piiscrub

Fast PII detection and redaction for text that is about to go into an LLM, a log file, or another agent.

Regex-based detection with checksum validation (Luhn for payment cards, Verhoeff for Aadhaar) to keep false positives low. One small dependency (`regex`), usable as a Rust library or a command-line tool.

## What it detects

| Kind | Example | Notes |
|---|---|---|
| `EMAIL` | `alice@example.com` | |
| `PHONE` | `+91 98765 43210`, `+44 20 7946 0958` | Indian mobile numbers and international `+CC` numbers |
| `AADHAAR` | `2345 6789 0124` | 12 digits, Verhoeff checksum must pass |
| `PAN` | `ABCDE1234F` | Indian Permanent Account Number format |
| `CREDIT_CARD` | `4111 1111 1111 1111` | 13-19 digits, Luhn checksum must pass |
| `IPV4` | `10.0.0.1` | |
| `GSTIN` | `27AAPFU0939F1ZV` | 15 characters, GST checksum must pass |
| `IFSC` | `SBIN0001234` | Indian bank branch code |

## Install

```bash
git clone https://github.com/arvenugopal/piiscrub
cd piiscrub
cargo install --path .
```

## Command line

```text
$ cat sample.txt
Hi, I am Ravi. Mail ravi@example.com, mobile +91 98765 43210,
PAN ABCDE1234F, Aadhaar 2345 6789 0124, card 4111 1111 1111 1111, server 10.0.0.1.

$ piiscrub sample.txt
Hi, I am Ravi. Mail [EMAIL], mobile [PHONE],
PAN [PAN], Aadhaar [AADHAAR], card [CREDIT_CARD], server [IPV4].

$ piiscrub --mask sample.txt
Hi, I am Ravi. Mail ****@*******.***, mobile +** ***** *****,
PAN **********, Aadhaar **** **** ****, card **** **** **** ****, server **.*.*.*.

$ piiscrub --only email,ip sample.txt
Hi, I am Ravi. Mail [EMAIL], mobile +91 98765 43210,
PAN ABCDE1234F, Aadhaar 2345 6789 0124, card 4111 1111 1111 1111, server [IPV4].

$ piiscrub --detect sample.txt; echo "exit=$?"
sample.txt:20-36	EMAIL
sample.txt:45-60	PHONE
...
exit=1
```

It reads stdin when no file is given, so it works in pipes:

```bash
kubectl logs my-pod | piiscrub > clean.log
```

`--detect` prints byte offsets only (never the matched text) and exits with status 1 if anything is found, which makes it usable as a CI or pre-commit check.

## Library

```toml
[dependencies]
piiscrub = { git = "https://github.com/arvenugopal/piiscrub" }
```

```rust
use piiscrub::{redact, redact_with, detect, Kind, Options, Style};

// Redact everything with [LABEL] placeholders
let clean = redact("Mail alice@example.com or call +91 98765 43210");
assert_eq!(clean, "Mail [EMAIL] or call [PHONE]");

// Mask instead, and only for some kinds
let opts = Options { style: Style::Mask, kinds: vec![Kind::Email] };
let masked = redact_with("bob@example.com from 10.0.0.1", &opts);

// Inspect findings without changing the text
for f in detect("host 10.0.0.1") {
    println!("{} at {}..{}", f.kind, f.start, f.end);
}
```

## Limitations

- Detection is pattern-based. It will miss PII that has no fixed format (names, addresses, free-text identifiers) and may flag look-alike strings.
- It is a safety net, not a compliance guarantee. Review it against your own data-protection requirements before relying on it.
- Phone detection targets Indian mobile numbers and `+`-prefixed international numbers; other national formats are not covered yet.

## Roadmap

- [ ] Python bindings (PyO3 + maturin) so it can be used from agent frameworks
- [ ] More detectors (passport numbers, IPv6)
- [ ] Reversible tokenization (replace with stable placeholders and restore later)
- [ ] Benchmarks against pure-Python regex implementations
- [ ] Streaming mode for very large files

## Development

```bash
cargo test
cargo clippy --all-targets
cargo fmt --all
```

See [CONTRIBUTING.md](CONTRIBUTING.md). New detectors are the easiest way to contribute.

## License

MIT. See [LICENSE](LICENSE).

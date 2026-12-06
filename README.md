# piiscrub

Fast PII detection and redaction for text that is about to go into an LLM, a log file, or another agent.

Regex-based detection with checksum validation (Luhn for payment cards, Verhoeff for Aadhaar, the GST checksum for GSTINs) to keep false positives low. One small dependency (`regex`), usable as a Rust library, a command-line tool, or a Python package.

- **Redact** with labels (`[EMAIL]`) or masks (`****@*******.***`)
- **Tokenize reversibly**: send `[EMAIL_1]` to the model, then put the real value back in its answer
- **Stream** files of any size line by line in constant memory
- **Python bindings**, about 9-10x faster than the same detectors in pure-Python `re` (see [Benchmarks](#benchmarks))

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
| `PASSPORT` | `J8369854` | Indian passport: a letter (not Q, X or Z) and 7 digits |
| `IPV6` | `2001:db8::8a2e:370:7334`, `fe80::1`, `::1` | Checked by the standard library's IPv6 parser |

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

`--only` accepts `email`, `phone`, `aadhaar`, `pan`, `card`, `ip` (both IPv4 and IPv6), `ipv4`, `ipv6`, `gstin`, `ifsc` and `passport`.

It reads stdin when no file is given, so it works in pipes:

```bash
kubectl logs my-pod | piiscrub > clean.log
```

`--detect` prints byte offsets only (never the matched text) and exits with status 1 if anything is found, which makes it usable as a CI or pre-commit check.

Input is processed line by line, so memory use stays flat however large the file is: a 256 MB log was redacted in 4.6 s using 13 MB of memory.

### Reversible tokenization

`--tokenize VAULT` replaces each value with a numbered token and saves the originals to `VAULT`. The same value always gets the same token, so a model can still tell that two mentions are the same person. `--restore VAULT` puts the originals back, for example in the model's reply:

```text
$ piiscrub --tokenize vault.tsv sample.txt > prompt.txt
$ cat prompt.txt
Hi, I am Ravi. Mail [EMAIL_1], mobile [PHONE_1],
PAN [PAN_1], Aadhaar [AADHAAR_1], card [CREDIT_CARD_1], server [IPV4_1].

$ echo "I have emailed [EMAIL_1] about card [CREDIT_CARD_1]." | piiscrub --restore vault.tsv
I have emailed ravi@example.com about card 4111 1111 1111 1111.
```

The vault is a plain tab-separated file holding the very values you are hiding. It is created readable only by you; keep it out of version control and delete it when you are done. Running `--tokenize` again with the same vault reuses its tokens and continues the numbering.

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

Reversible tokens and streaming:

```rust
use piiscrub::{redact_stream, Options, Vault};
use std::io::{stdin, stdout};

let mut vault = Vault::new();
let prompt = vault.tokenize("Refund ravi@example.com, PAN ABCDE1234F");
assert_eq!(prompt, "Refund [EMAIL_1], PAN [PAN_1]");
let answer = vault.restore("Done, I emailed [EMAIL_1].");
assert_eq!(answer, "Done, I emailed ravi@example.com.");

// Redact stdin to stdout one line at a time
redact_stream(stdin().lock(), stdout().lock(), &Options::default())?;
```

`detect_stream`, `tokenize_stream` and `restore_stream` work the same way, and `Vault::to_tsv` / `Vault::from_tsv` save and load a vault.

## Python

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install maturin
cd python && maturin develop --release && cd ..
```

```python
import piiscrub

piiscrub.redact("Mail ravi@example.com or call +91 98765 43210")
# 'Mail [EMAIL] or call [PHONE]'
piiscrub.redact("card 4111 1111 1111 1111", mask=True)
# 'card **** **** **** ****'
piiscrub.detect("host 10.0.0.1", kinds=["ip"])
# [('IPV4', 5, 13, '10.0.0.1')]

vault = piiscrub.Vault()
prompt = vault.tokenize("Refund ravi@example.com, PAN ABCDE1234F")
# 'Refund [EMAIL_1], PAN [PAN_1]'
reply = call_your_llm(prompt)
print(vault.restore(reply))
```

Offsets from `detect` count characters, so `text[start:end]` is the match. The module is built against the stable ABI and works on CPython 3.9 and later. See [python/README.md](python/README.md).

## Benchmarks

`benchmarks/bench.py` runs piiscrub (through the Python bindings) against the same detectors, checksums and overlap rules written in pure Python with `re`. It first checks that both produce identical findings and identical redacted text, then times them.

```bash
python benchmarks/bench.py --size-mb 4
```

Results on a 4 MB generated corpus (43,131 lines, 33,225 findings), Linux x86_64 cloud VM, CPython 3.13, best of 5 runs:

| Task | piiscrub (Rust) | Pure Python `re` | Speedup |
|---|---|---|---|
| `detect` | 0.064 s (62.6 MB/s) | 0.579 s (6.9 MB/s) | 9.1x |
| `redact` | 0.061 s (65.8 MB/s) | 0.587 s (6.8 MB/s) | 9.7x |

Numbers depend on the machine and on how dense the PII is. Run the script yourself for your own figures.

## Limitations

- Detection is pattern-based. It will miss PII that has no fixed format (names, addresses, free-text identifiers) and may flag look-alike strings.
- It is a safety net, not a compliance guarantee. Review it against your own data-protection requirements before relying on it.
- Phone detection targets Indian mobile numbers and `+`-prefixed international numbers; other national formats are not covered yet.
- Passport detection follows the Indian format, a letter and seven digits, which other reference numbers can share. Leave it out with `--only` if that is noisy for your data.
- Streaming works line by line. A file with one enormous line is still read into memory one line at a time, so its longest line sets the memory use.

## Roadmap

- [x] Python bindings (PyO3 + maturin) so it can be used from agent frameworks
- [x] More detectors (IFSC, GSTIN, passport numbers, IPv6)
- [x] Reversible tokenization (replace with stable placeholders and restore later)
- [x] Benchmarks against pure-Python regex implementations
- [x] Streaming mode for very large files

Ideas for what comes next: more national phone and ID formats, a published PyPI wheel, and a JSON output mode for `--detect`.

## Development

```bash
cargo test
cargo clippy --all-targets
cargo fmt --all
```

Python bindings and benchmark (inside a virtualenv):

```bash
pip install maturin pytest
cd python && maturin develop --release && pytest -q tests && cd ..
python benchmarks/bench.py --size-mb 1
```

See [CONTRIBUTING.md](CONTRIBUTING.md). New detectors are the easiest way to contribute.

## License

MIT. See [LICENSE](LICENSE).

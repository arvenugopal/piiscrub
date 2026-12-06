# piiscrub for Python

Python bindings for [piiscrub](https://github.com/arvenugopal/piiscrub): fast PII
detection and redaction, written in Rust, for text headed into an LLM, a log or
another agent.

```python
import piiscrub

piiscrub.redact("Mail ravi@example.com or call +91 98765 43210")
# 'Mail [EMAIL] or call [PHONE]'

piiscrub.redact("card 4111 1111 1111 1111", mask=True)
# 'card **** **** **** ****'

piiscrub.detect("host 10.0.0.1", kinds=["ip"])
# [('IPV4', 5, 13, '10.0.0.1')]   offsets are character offsets

vault = piiscrub.Vault()
prompt = vault.tokenize("Refund ravi@example.com, PAN ABCDE1234F")
# 'Refund [EMAIL_1], PAN [PAN_1]'
answer = "I have emailed [EMAIL_1] about the refund."   # e.g. from an LLM
vault.restore(answer)
# 'I have emailed ravi@example.com about the refund.'
```

Kinds: `email`, `phone`, `aadhaar`, `pan`, `card`, `ip` (IPv4 and IPv6),
`ipv4`, `ipv6`, `gstin`, `ifsc`, `passport`. `piiscrub.KINDS` lists the labels.

A vault can be saved with `vault.to_tsv()` and loaded with
`piiscrub.Vault.from_tsv(text)`; the format is shared with the
`piiscrub --tokenize` command-line tool. It holds the original values, so store
it as carefully as the data itself.

## Build from source

Needs a Rust toolchain and Python 3.9 or later.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install maturin
cd python && maturin develop --release
```

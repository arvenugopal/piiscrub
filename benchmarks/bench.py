"""Benchmark piiscrub (Rust, via the Python bindings) against the same
detectors written in pure Python with the standard ``re`` module.

Both implementations must produce identical output on the generated corpus
before anything is timed, so the comparison is like for like.

    cd python && maturin develop --release && cd ..
    python benchmarks/bench.py --size-mb 4
"""

import argparse
import ipaddress
import platform
import random
import re
import statistics
import sys
import time

# --- Pure-Python reference implementation --------------------------------
# Mirrors src/lib.rs: same patterns, checksums and overlap resolution.


def luhn_valid(s):
    digits = [int(c) for c in s if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


VERHOEFF_D = [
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
]
VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def verhoeff_valid(s):
    digits = [int(c) for c in s if c.isdigit()]
    if len(digits) != 12:
        return False
    c = 0
    for i, d in enumerate(reversed(digits)):
        c = VERHOEFF_D[c][VERHOEFF_P[i % 8][d]]
    return c == 0


GST_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def gstin_valid(s):
    if len(s) != 15:
        return False
    total = 0
    for i, ch in enumerate(s[:14]):
        value = GST_CHARS.find(ch)
        if value < 0:
            return False
        product = value * (1 if i % 2 == 0 else 2)
        total += product // 36 + product % 36
    return GST_CHARS[(36 - total % 36) % 36] == s[14]


IPV6_RUN = re.compile(r"[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*")


def is_word(ch):
    return ch.isascii() and (ch.isalnum() or ch == "_")


def scan_ipv6(text):
    out = []
    for m in IPV6_RUN.finditer(text):
        start, end = m.span()
        if start > 0 and is_word(text[start - 1]):
            continue
        if end < len(text) and is_word(text[end]):
            continue
        while end > start and text[end - 1] == ".":
            end -= 1
        if end - start >= 2 and text[end - 1] == ":" and text[end - 2] != ":":
            end -= 1
        candidate = text[start:end]
        if candidate.count(":") < 2:
            continue
        try:
            ipaddress.IPv6Address(candidate)
        except ValueError:
            continue
        hex_digits = sum(c in "0123456789abcdefABCDEF" for c in candidate)
        if "::" in candidate and hex_digits < 3 and candidate != "::1":
            continue
        out.append((start, end))
    return out


REGEX_DETECTORS = [
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), None),
    (
        "PHONE",
        re.compile(
            r"(?:(?:\+91[ -]?)?\b[6-9]\d{4}[ -]?\d{5}\b"
            r"|\+\d{1,3}[ -]?\d{2,4}[ -]?\d{3,4}[ -]?\d{3,4}\b)"
        ),
        None,
    ),
    ("AADHAAR", re.compile(r"\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b"), verhoeff_valid),
    ("PAN", re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"), None),
    ("CREDIT_CARD", re.compile(r"\b\d(?:[ -]?\d){12,18}\b"), luhn_valid),
    (
        "IPV4",
        re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
        None,
    ),
    ("GSTIN", re.compile(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b"), gstin_valid),
    ("IFSC", re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"), None),
    ("PASSPORT", re.compile(r"\b[A-PR-WY][1-9]\d{5}[1-9]\b"), None),
]


def py_detect(text):
    found = []
    for label, pattern, validate in REGEX_DETECTORS:
        for m in pattern.finditer(text):
            if validate is None or validate(m.group()):
                found.append((m.start(), m.end(), label))
    for start, end in scan_ipv6(text):
        found.append((start, end, "IPV6"))
    found.sort(key=lambda f: (f[0], -f[1]))
    kept, last_end = [], 0
    for f in found:
        if f[0] >= last_end:
            kept.append(f)
            last_end = f[1]
    return kept


def py_redact(text):
    parts, cursor = [], 0
    for start, end, label in py_detect(text):
        parts.append(text[cursor:start])
        parts.append(f"[{label}]")
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)


# --- Corpus ---------------------------------------------------------------

WORDS = (
    "the order was shipped to customer after payment confirmation and the "
    "invoice total includes tax refund request ticket status pending resolved "
    "agent replied with update server restarted at deploy build version log "
    "error warning retry timeout connection user session token expired"
).split()


def make_corpus(size_bytes, seed=7):
    rng = random.Random(seed)
    pii = [
        lambda: f"{rng.choice(['ravi', 'asha', 'john.doe', 'm_k'])}{rng.randint(1, 999)}@example.com",
        lambda: f"+91 {rng.randint(60000, 99999)} {rng.randint(10000, 99999)}",
        lambda: "2345 6789 0124",
        lambda: "ABCDE1234F",
        lambda: "4111 1111 1111 1111",
        lambda: f"10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}",
        lambda: "27AAPFU0939F1ZV",
        lambda: "SBIN0001234",
        lambda: "J8369854",
        lambda: f"2001:db8::{rng.randint(1, 0xFFFF):x}",
        # Near misses that must not be flagged.
        lambda: f"order {rng.randint(1000000000, 1999999999)}",
        lambda: f"at {rng.randint(0, 23):02}:{rng.randint(0, 59):02}:{rng.randint(0, 59):02}",
        lambda: "use std::fmt::Display;",
    ]
    lines, size = [], 0
    while size < size_bytes:
        words = [rng.choice(WORDS) for _ in range(rng.randint(8, 16))]
        for _ in range(rng.randint(0, 2)):
            words.insert(rng.randint(0, len(words)), rng.choice(pii)())
        line = " ".join(words) + "\n"
        lines.append(line)
        size += len(line)
    return "".join(lines)


def best_of(fn, arg, repeat):
    times = []
    for _ in range(repeat):
        t0 = time.perf_counter()
        fn(arg)
        times.append(time.perf_counter() - t0)
    return min(times), statistics.median(times)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--size-mb", type=float, default=4.0, help="corpus size in MB")
    parser.add_argument("--repeat", type=int, default=5, help="runs per measurement")
    args = parser.parse_args()

    try:
        import piiscrub
    except ImportError:
        sys.exit("piiscrub is not installed: run `cd python && maturin develop --release` first")

    text = make_corpus(int(args.size_mb * 1024 * 1024))
    mb = len(text.encode()) / (1024 * 1024)

    # Correctness first: identical findings and identical output.
    rust_found = [(s, e, k) for k, s, e, _ in piiscrub.detect(text)]
    py_found = py_detect(text)
    if rust_found != py_found:
        first = next(
            (i for i, (a, b) in enumerate(zip(rust_found, py_found)) if a != b),
            min(len(rust_found), len(py_found)),
        )
        rust = rust_found[first] if first < len(rust_found) else None
        python = py_found[first] if first < len(py_found) else None
        sys.exit(f"implementations disagree at finding {first}: rust={rust} python={python}")
    if piiscrub.redact(text) != py_redact(text):
        sys.exit("implementations disagree on redacted output")

    print(f"corpus: {mb:.1f} MB, {text.count(chr(10)):,} lines, {len(py_found):,} findings "
          f"(outputs identical)")
    print(f"python {platform.python_version()} on {platform.system()} {platform.machine()}")
    print(f"best of {args.repeat} runs\n")
    print(f"{'task':<8} {'implementation':<16} {'best (s)':>9} {'median (s)':>11} {'MB/s':>8}")

    for task, rust_fn, py_fn in [
        ("detect", piiscrub.detect, py_detect),
        ("redact", piiscrub.redact, py_redact),
    ]:
        results = {}
        for name, fn in [("piiscrub (Rust)", rust_fn), ("pure Python re", py_fn)]:
            best, median = best_of(fn, text, args.repeat)
            results[name] = best
            print(f"{task:<8} {name:<16} {best:>9.3f} {median:>11.3f} {mb / best:>8.1f}")
        speedup = results["pure Python re"] / results["piiscrub (Rust)"]
        print(f"{task:<8} {'speedup':<16} {speedup:>8.1f}x\n")


if __name__ == "__main__":
    main()

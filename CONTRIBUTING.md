# Contributing

Thanks for helping out. Small, focused pull requests are easiest to review.

## Adding a detector

1. Add a variant to `Kind` in `src/lib.rs` (and to `Kind::ALL`, `label`, and `from_name`).
2. Add a `build(...)` entry in `detectors()` with a regex. If the identifier has a checksum, add a validator function and pass it as the last argument.
3. Add tests covering a valid match, an invalid match, and a near-miss.
4. Mirror the detector in the pure-Python reference in `benchmarks/bench.py` (CI fails if the two disagree), and add an example to its corpus.
5. Add a row to the detector table in the README and the name to the `--only` help text in `src/main.rs`.

No detector may match a newline: streaming mode processes input one line at a time and relies on this.

## Before opening a pull request

```bash
cargo fmt --all
cargo clippy --all-targets
cargo test
```

If you changed detectors or the Python bindings, also run (inside a virtualenv):

```bash
pip install maturin pytest
cd python && maturin develop --release && pytest -q tests && cd ..
python benchmarks/bench.py --size-mb 1
```

## Reporting issues

Please include a minimal example input. Use fake data only: never paste real personal information into an issue.

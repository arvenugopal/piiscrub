# Contributing

Thanks for helping out. Small, focused pull requests are easiest to review.

## Adding a detector

1. Add a variant to `Kind` in `src/lib.rs` (and to `Kind::ALL`, `label`, and `from_name`).
2. Add a `build(...)` entry in `detectors()` with a regex. If the identifier has a checksum, add a validator function and pass it as the last argument.
3. Add tests covering a valid match, an invalid match, and a near-miss.
4. Add a row to the detector table in the README.

## Before opening a pull request

```bash
cargo fmt --all
cargo clippy --all-targets
cargo test
```

## Reporting issues

Please include a minimal example input. Use fake data only: never paste real personal information into an issue.

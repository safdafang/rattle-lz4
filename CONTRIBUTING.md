# Contributing

Contributions that strengthen formal proofs, expand LZ4 Frame or Block coverage, or add differential test cases are welcome.

## Verification requirements

Every pull request must pass the full CI suite:

- No `unsafe` blocks in `.rt` sources.
- No `proved = False` or `unproved` attributes in `BUILD.bazel`.
- No `axiom` declarations or `?` holes in `.antt` files.
- All targets build and pass `bazel test //...` cleanly under `#![total]`.
- Bidirectional differential and fuzz checks against reference `liblz4` and `libxxhash` pass with zero mismatches and zero panics.

# Security Policy

## Scope and status

`rattle-lz4` is a formally verified zero-allocation LZ4 compression library built on Anthropic's research-preview Rattle compiler and AnTT proof assistant. Neither upstream Rattle nor this crate collection has undergone an independent third-party security audit. Do not rely on compiled outputs in high-stakes production environments without independent review.

## Reporting a vulnerability

If you discover a soundness bug, decompression-bomb bypass, frame parsing flaw, or reference compatibility mismatch, please open a private security advisory on GitHub rather than filing a public issue.

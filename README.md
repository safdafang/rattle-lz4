<p align="center">
  <img src="docs/assets/banner.png" alt="rattle-lz4: formally verified LZ4 compression for Rattle and AnTT" width="100%">
</p>

<p align="center">
  <a href="https://github.com/safdafang/rattle-lz4/actions/workflows/ci.yml"><img src="https://github.com/safdafang/rattle-lz4/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/safdafang/rattle-lz4/releases"><img src="https://img.shields.io/github/v/release/safdafang/rattle-lz4?color=58a6ff" alt="Release"></a>
  <img src="https://img.shields.io/badge/rattle-0.1.0-b84a27" alt="Rattle 0.1.0">
  <img src="https://img.shields.io/badge/proved-6%2F6%20targets-1b7a4b" alt="Proved 6/6">
  <img src="https://img.shields.io/badge/unsafe%20%2F%20axioms-0%20%2F%200-1b7a4b" alt="Zero unsafe, zero axioms">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-334ec2" alt="Apache-2.0"></a>
</p>

<p align="center">
  <b>End-to-end verified zero-allocation LZ4 compression for Rattle.</b><br>
  LZ4 Block Format, Frame Format v1.6.4, and XXH32 checksums compiled under <code>#![total]</code>,<br>
  checked in AnTT down to x86-64 machine-code verdicts with zero <code>unsafe</code> and zero axioms.
</p>

<p align="center">
  <a href="#crates">Crates</a> &middot;
  <a href="#see-it-in-action">Demo</a> &middot;
  <a href="#formal-guarantees">Formal guarantees</a> &middot;
  <a href="#benchmarks">Benchmarks</a> &middot;
  <a href="#differential-testing">Differential testing</a> &middot;
  <a href="#usage">Usage</a> &middot;
  <a href="#building-and-proving">Build &amp; prove</a> &middot;
  <a href="#security">Security</a>
</p>

## Why

Compression codecs are a classic source of high-severity memory bugs: out-of-bounds reads on truncated length varints, integer overflows on crafted `0xFF` extension chains, wild backreference pointers on zero or out-of-window offsets, decompression bombs that overrun caller buffers, and silent corruption when frame or block checksums are skipped.

**rattle-lz4** implements a modular, zero-allocation LZ4 stack in [Rattle](https://github.com/anthropics/rattle) where every crate and O3 binary compiles under `#![total]` with AnTT proofs and zero `proved = False` escape hatches. Every crate is standalone in Bazel and wire-compatible in both directions with reference C `liblz4` and the `lz4` CLI.

## See it in action

<p align="center">
  <img src="docs/assets/demo.gif" alt="bazel test running AnTT proofs, liblz4 differential checks, and O3 benchmarks" width="820">
</p>

## Crates

| Target | Standard | Highlights |
|---|---|---|
| `//xxh32:lz4_xxh32` | xxHash32 | One-shot `xxh32`, streaming `Xxh32`, `header_checksum`, proved `round_spec` / `avalanche_spec` |
| `//block:lz4_block` | LZ4 Block Format | 4096-entry stack hash-table `compress`, `compress_literals`, bomb-safe `decompress` with overlapping RLE copy, `max_compressed_size` |
| `//frame:lz4_frame` | LZ4 Frame Format v1.6.4 | Magic `0x184D2204`, FLG/BD/HC checks, independent blocks (64K/256K/1M/4M), block checksums, content checksum, content size, `frame_compress_bound` |
| `//:rattle_lz4` | Umbrella | Re-exports `xxh32`, `block`, and `frame` with an end-to-end integration test |
| `//benches:lz4_bench` | O3 benchmark | Proved `o3 = True` single-threaded throughput benchmark across text, repetitive, and binary corpora |
| `//tools/diff_oracle:lz4_oracle` | O3 diff oracle | Proved `o3 = True` stdin/stdout oracle for bidirectional `liblz4` / `libxxhash` differential and fuzz testing |

## Formal guarantees

Every target in this repository satisfies the static policy enforced in [CI](.github/workflows/ci.yml):

| Property | Scope | Formal guarantee in AnTT |
|---|---|---|
| Hygiene | All crates & binaries | Zero `unsafe` blocks, zero AnTT `axiom` declarations, zero `?` proof holes, zero `proved = False` targets |
| Totality & memory safety | `xxh32`, `block`, `frame` | Every loop carries an explicit termination measure and invariant in `proofs/Invariants.antt`; every slice index and cast is proved in bounds |
| Hostile input rejection | `block::decompress`, `frame::decompress_frame` | Zero offsets, `offset > dst_pos`, truncated length varints, bad magic/headers, invalid checksums, and trailing bytes return typed `Err(...)` without panics |
| Decompression bomb protection | `block::decompress`, `frame::decompress_frame` | Strict postcondition `elim result [ Ok written ↦ written ≤ length dst.old \| Err _ ↦ ⊤ ]` and `length dst.new ≡ length dst.old` |
| Bound exactness & overflow freedom | `block::max_compressed_size`, `frame::frame_compress_bound` | Proved `< 2^31` and `< 2^64` for all `n ≤ MAX_INPUT_SIZE`; `max_compressed_size_covers_literals` proves worst-case literal encoding always fits |
| Overlapping RLE semantics | `block/specs/Lib.antt` | `rle_offset_one_replicates` proves offset-1 overlapping copy replicates `before[out_pos - 1]` across all `match_len` bytes |
| Formal round-trip theorem | `block::compress_literals` + `block::decompress` | `compress_literals` proves `IsLiteralBlock` and `decompress` proves `literal_round_trip`: for any valid literal block, `decompress` returns `Ok(raw.len())` with exact bytewise equality `BytesEqPrefix raw dst.new (length raw)` |

## Benchmarks

Measured with `bazel run //benches:lz4_bench` (`o3 = True`, single thread, 64 KiB buffers, Intel Core i7-10750H x86-64 inside Linux container):

| Operation | Corpus | Throughput | Ratio | Notes |
|---|---|---|---|---|
| `xxh32` | 64 KiB binary | **4,012.1 MiB/s** | - | 4-lane stripe loop, zero `unsafe` |
| `block_compress` | Structured text | **413.6 MiB/s** | 33.1% | 4096-entry stack hash table |
| `block_decompress` | Structured text | **1,861.6 MiB/s** | - | Bomb-safe checked decoder |
| `frame_compress` | Structured text | **403.6 MiB/s** | 33.2% | 64 KiB independent blocks + XXH32 content checksum |
| `frame_decompress` | Structured text | **1,426.7 MiB/s** | - | Full header + content XXH32 verification |
| `block_compress` | Repetitive / RLE | **1,714.6 MiB/s** | 0.6% | Long overlapping matches |
| `block_decompress` | Repetitive / RLE | **24,866.8 MiB/s** | - | Overlapping RLE copy |
| `frame_compress` | Repetitive / RLE | **1,234.5 MiB/s** | 0.6% | Independent blocks + XXH32 |
| `frame_decompress` | Repetitive / RLE | **3,460.7 MiB/s** | - | Checksum-bound RLE decode |
| `block_compress` | High-entropy binary | **18,614.8 MiB/s** | 100.3% | Adaptive skip on incompressible data |
| `block_decompress` | High-entropy binary | **23,429.8 MiB/s** | - | Literal-run decode |
| `frame_compress` | High-entropy binary | **3,121.0 MiB/s** | 100.0% | Uncompressed block fallback + XXH32 |
| `frame_decompress` | High-entropy binary | **3,625.7 MiB/s** | - | Raw block copy + XXH32 |

## Differential testing

In addition to official xxHash32 test vectors and unit tests in every crate, CI builds the proved O3 oracle (`//tools/diff_oracle:lz4_oracle`) and runs [tools/diff_test.py](tools/diff_test.py) against reference C **`liblz4.so.1`**, **`libxxhash.so.0`**, and the **`lz4` CLI**:

```sh
bazel build //tools/diff_oracle:lz4_oracle
python3 tools/diff_test.py --binary "$(bazel info bazel-bin)/tools/diff_oracle/lz4_oracle" --cases 600 --fuzz 1000
```

Each CI run executes **5,472 bidirectional differential and fuzz checks** across zeros, periodic RLE patterns (offsets 1..7), structured text, incompressible random data, multi-block frames (> 64 KiB), all Frame v1.6.4 flag combinations, and 1,000 hostile/corrupted/bomb fuzz inputs with **0 mismatches** and **0 panics**.

## Usage

Depend on individual crates or the umbrella library from your `BUILD.bazel`:

```starlark
load("@rattle//bazel:rules.bzl", "rattle_binary")

rattle_binary(
    name = "compress_demo",
    deps = [
        "@rattle//library/std",
        "@rattle_lz4//:rattle_lz4",
    ],
)
```

Compress and verify an LZ4 Frame v1.6.4 stream with zero heap allocation:

```rust
use rattle_lz4::{block, frame, xxh32};

let payload = b"rattle-lz4 verified compression payload";
let checksum = xxh32::xxh32(payload, 0);

let mut blk_out = [0u8; 128];
let mut blk_dec = [0u8; 128];
let blk_len = block::compress(payload, &mut blk_out).unwrap();
let raw_len = block::decompress(&blk_out[0..blk_len], &mut blk_dec).unwrap();
assert!(&blk_dec[0..raw_len] == payload);

let opts = frame::FrameOptions {
    block_max_size_id: frame::BLOCK_SIZE_64K,
    block_checksum: true,
    content_checksum: true,
    content_size: true,
};
let mut frm_out = [0u8; 128];
let mut frm_dec = [0u8; 128];
let frm_len = frame::compress_frame(payload, &mut frm_out, &opts).unwrap();
let dec_len = frame::decompress_frame(&frm_out[0..frm_len], &mut frm_dec).unwrap();
assert!(&frm_dec[0..dec_len] == payload);
assert!(xxh32::xxh32(&frm_dec[0..dec_len], 0) == checksum);
```

## Building and proving

With the prebuilt Docker toolchain (Linux x86-64):

```sh
docker run --rm -v "$PWD":/workspace -w /workspace ghcr.io/rattle-tools/rattle:0.1.0 \
  bazel test --override_module=rattle=/opt/rattle/rattle //...
```

With a local Rattle checkout configured in `user.bazelrc`:

```sh
echo "common --override_module=rattle=/path/to/rattle/rattle" > user.bazelrc
bazel test //...
```

## Security

Upstream Rattle and AnTT are unmaintained research previews and have not undergone an independent third-party security audit. While all slice accesses, integer casts, and output bounds are formally proved in AnTT down to x86-64 verdicts, production deployments should perform independent review. See [SECURITY.md](SECURITY.md).

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).

#!/usr/bin/env python3
"""Bidirectional differential and fuzz test harness for rattle-lz4 vs reference liblz4 / libxxhash."""

import argparse
import ctypes
import random
import shutil
import subprocess
import sys


class Lz4fFrameInfo(ctypes.Structure):
    _fields_ = [
        ("blockSizeID", ctypes.c_uint),
        ("blockMode", ctypes.c_uint),
        ("contentChecksumFlag", ctypes.c_uint),
        ("frameType", ctypes.c_uint),
        ("contentSize", ctypes.c_ulonglong),
        ("dictID", ctypes.c_uint),
        ("blockChecksumFlag", ctypes.c_uint),
    ]


class Lz4fPreferences(ctypes.Structure):
    _fields_ = [
        ("frameInfo", Lz4fFrameInfo),
        ("compressionLevel", ctypes.c_int),
        ("autoFlush", ctypes.c_uint),
        ("favorDecSpeed", ctypes.c_uint),
        ("reserved", ctypes.c_uint * 3),
    ]


class ReferenceLibs:
    def __init__(self):
        self.lz4 = ctypes.CDLL("liblz4.so.1")
        self.xxh = ctypes.CDLL("libxxhash.so.0")

        self.xxh.XXH32.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32]
        self.xxh.XXH32.restype = ctypes.c_uint32

        self.lz4.LZ4_compressBound.argtypes = [ctypes.c_int]
        self.lz4.LZ4_compressBound.restype = ctypes.c_int

        self.lz4.LZ4_compress_default.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_int,
        ]
        self.lz4.LZ4_compress_default.restype = ctypes.c_int

        self.lz4.LZ4_decompress_safe.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_int,
        ]
        self.lz4.LZ4_decompress_safe.restype = ctypes.c_int

        self.lz4.LZ4F_compressFrameBound.argtypes = [ctypes.c_size_t, ctypes.POINTER(Lz4fPreferences)]
        self.lz4.LZ4F_compressFrameBound.restype = ctypes.c_size_t

        self.lz4.LZ4F_compressFrame.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(Lz4fPreferences),
        ]
        self.lz4.LZ4F_compressFrame.restype = ctypes.c_size_t

        self.lz4.LZ4F_createDecompressionContext.argtypes = [
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_uint,
        ]
        self.lz4.LZ4F_createDecompressionContext.restype = ctypes.c_size_t

        self.lz4.LZ4F_freeDecompressionContext.argtypes = [ctypes.c_void_p]
        self.lz4.LZ4F_freeDecompressionContext.restype = ctypes.c_size_t

        self.lz4.LZ4F_decompress.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_void_p,
        ]
        self.lz4.LZ4F_decompress.restype = ctypes.c_size_t

    def xxh32(self, data: bytes, seed: int) -> int:
        return int(self.xxh.XXH32(data, len(data), seed & 0xFFFFFFFF))

    def block_compress(self, data: bytes) -> bytes:
        cap = self.lz4.LZ4_compressBound(len(data))
        dst = ctypes.create_string_buffer(cap)
        n = self.lz4.LZ4_compress_default(data, dst, len(data), cap)
        if n <= 0:
            raise RuntimeError(f"LZ4_compress_default failed: {n}")
        return dst.raw[:n]

    def block_decompress(self, comp: bytes, max_out: int) -> bytes:
        dst = ctypes.create_string_buffer(max(max_out, 1))
        n = self.lz4.LZ4_decompress_safe(comp, dst, len(comp), max_out)
        if n < 0:
            raise RuntimeError(f"LZ4_decompress_safe rejected valid block: {n}")
        return dst.raw[:n]

    def frame_compress(self, data: bytes, block_id: int, bchk: bool, cchk: bool, csize: bool) -> bytes:
        prefs = Lz4fPreferences()
        prefs.frameInfo.blockSizeID = block_id
        prefs.frameInfo.blockMode = 1  # LZ4F_blockIndependent
        prefs.frameInfo.contentChecksumFlag = 1 if cchk else 0
        prefs.frameInfo.blockChecksumFlag = 1 if bchk else 0
        prefs.frameInfo.contentSize = len(data) if csize else 0
        cap = self.lz4.LZ4F_compressFrameBound(len(data), ctypes.byref(prefs))
        dst = ctypes.create_string_buffer(cap)
        n = self.lz4.LZ4F_compressFrame(dst, cap, data, len(data), ctypes.byref(prefs))
        if n > cap:
            raise RuntimeError(f"LZ4F_compressFrame error code: {n}")
        return dst.raw[:n]

    def frame_decompress(self, frame_bytes: bytes, expected_cap: int) -> bytes:
        dctx = ctypes.c_void_p()
        rc = self.lz4.LZ4F_createDecompressionContext(ctypes.byref(dctx), 100)
        if rc != 0:
            raise RuntimeError(f"LZ4F_createDecompressionContext failed: {rc}")
        try:
            out = bytearray()
            src_off = 0
            chunk_cap = max(expected_cap + 64, 4096)
            buf = ctypes.create_string_buffer(chunk_cap)
            while True:
                src_sz = ctypes.c_size_t(len(frame_bytes) - src_off)
                dst_sz = ctypes.c_size_t(chunk_cap)
                src_ptr = ctypes.c_char_p(frame_bytes[src_off:])
                hint = self.lz4.LZ4F_decompress(
                    dctx,
                    buf,
                    ctypes.byref(dst_sz),
                    src_ptr,
                    ctypes.byref(src_sz),
                    None,
                )
                if hint >= 0xFFFFFFFFFFFF0000:
                    raise RuntimeError(f"LZ4F_decompress failed with error {hint}")
                if dst_sz.value > 0:
                    out.extend(buf.raw[: dst_sz.value])
                src_off += src_sz.value
                if hint == 0:
                    break
                if src_sz.value == 0 and dst_sz.value == 0:
                    raise RuntimeError("LZ4F_decompress stalled")
            if src_off != len(frame_bytes):
                raise RuntimeError(f"LZ4F_decompress did not consume full frame ({src_off}/{len(frame_bytes)})")
            return bytes(out)
        finally:
            self.lz4.LZ4F_freeDecompressionContext(dctx)


class Oracle:
    def __init__(self, binary_path: str):
        self.proc = subprocess.Popen(
            [binary_path],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

    def _call(self, line: str) -> str:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        resp = self.proc.stdout.readline()
        if not resp:
            err = self.proc.stderr.read() if self.proc.stderr else ""
            raise RuntimeError(f"Oracle exited unexpectedly (rc={self.proc.poll()}): {err}")
        return resp.strip()

    @staticmethod
    def _enc(data: bytes) -> str:
        return "-" if not data else data.hex()

    @staticmethod
    def _dec(token: str) -> bytes:
        return b"" if token == "-" else bytes.fromhex(token)

    def xxh32(self, data: bytes, seed: int) -> int:
        resp = self._call(f"XXH32 {seed & 0xFFFFFFFF} {self._enc(data)}")
        parts = resp.split()
        if len(parts) != 2 or parts[0] != "OK":
            raise RuntimeError(f"XXH32 oracle error: {resp}")
        return int(parts[1], 16)

    def blk_comp(self, data: bytes) -> bytes:
        resp = self._call(f"BLK_COMP {self._enc(data)}")
        parts = resp.split()
        if len(parts) != 2 or parts[0] != "OK":
            raise RuntimeError(f"BLK_COMP oracle error: {resp}")
        return self._dec(parts[1])

    def blk_comp_lit(self, data: bytes) -> bytes:
        resp = self._call(f"BLK_COMP_LIT {self._enc(data)}")
        parts = resp.split()
        if len(parts) != 2 or parts[0] != "OK":
            raise RuntimeError(f"BLK_COMP_LIT oracle error: {resp}")
        return self._dec(parts[1])

    def blk_dec(self, comp: bytes, max_out: int):
        resp = self._call(f"BLK_DEC {max_out} {self._enc(comp)}")
        parts = resp.split()
        if len(parts) == 2 and parts[0] == "OK":
            return True, self._dec(parts[1])
        if len(parts) >= 2 and parts[0] == "ERR":
            return False, parts[1]
        raise RuntimeError(f"BLK_DEC malformed oracle response: {resp}")

    def frm_comp(self, data: bytes, bid: int, bchk: bool, cchk: bool, csize: bool) -> bytes:
        resp = self._call(f"FRM_COMP {bid} {int(bchk)} {int(cchk)} {int(csize)} {self._enc(data)}")
        parts = resp.split()
        if len(parts) != 2 or parts[0] != "OK":
            raise RuntimeError(f"FRM_COMP oracle error: {resp}")
        return self._dec(parts[1])

    def frm_dec(self, frame_bytes: bytes, max_out: int):
        resp = self._call(f"FRM_DEC {max_out} {self._enc(frame_bytes)}")
        parts = resp.split()
        if len(parts) == 2 and parts[0] == "OK":
            return True, self._dec(parts[1])
        if len(parts) >= 2 and parts[0] == "ERR":
            return False, parts[1]
        raise RuntimeError(f"FRM_DEC malformed oracle response: {resp}")

    def close(self):
        try:
            if self.proc.stdin:
                self.proc.stdin.write("QUIT\n")
                self.proc.stdin.flush()
                self.proc.stdin.close()
        except Exception:
            pass
        self.proc.wait(timeout=5)


def make_corpus_sample(rng: random.Random, idx: int) -> bytes:
    kind = idx % 7
    if kind == 0:
        # All zeros (extreme RLE offset=1)
        n = rng.choice([0, 1, 4, 12, 13, 15, 16, 255, 270, 525, 1024, 4096])
        return b"\x00" * n
    if kind == 1:
        # Short periodic RLE patterns (offset 1..7, triggers overlapping match copy)
        period = rng.choice([1, 2, 3, 4, 5, 7])
        pat = bytes(rng.randrange(256) for _ in range(period))
        n = rng.randint(1, 2048)
        return (pat * ((n // period) + 1))[:n]
    if kind == 2:
        # English / structured log text
        words = [
            b"rattle ", b"lz4 ", b"verified ", b"frame ", b"block ", b"xxh32 ",
            b"checksum ", b"offset ", b"literal ", b"match ", b"2026-12-20 ", b"INFO ",
        ]
        out = bytearray()
        target = rng.randint(0, 4096)
        while len(out) < target:
            out.extend(rng.choice(words))
        return bytes(out[:target])
    if kind == 3:
        # Pure pseudorandom incompressible bytes
        n = rng.randint(0, 2048)
        return rng.randbytes(n)
    if kind == 4:
        # Mixed compressible runs + incompressible noise
        out = bytearray()
        for _ in range(rng.randint(1, 10)):
            if rng.random() < 0.5:
                b = bytes([rng.randrange(256)])
                out.extend(b * rng.randint(4, 300))
            else:
                out.extend(rng.randbytes(rng.randint(1, 200)))
        return bytes(out)
    if kind == 5:
        # Boundary sizes around varint and hash boundaries
        n = rng.choice([0, 1, 2, 3, 4, 5, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 269, 270, 271, 524, 525, 526])
        return bytes(((i * 37 + idx) & 0xFF) for i in range(n))
    # Long-distance matches (offset up to 4096)
    base = rng.randbytes(rng.randint(16, 256))
    gap = rng.randbytes(rng.randint(32, 2048))
    return base + gap + base + gap[:17] + base


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True, help="Path to lz4_oracle binary")
    ap.add_argument("--cases", type=int, default=600, help="Number of randomized inputs per suite")
    ap.add_argument("--fuzz", type=int, default=1000, help="Number of hostile/corrupted fuzz inputs")
    ap.add_argument("--seed", type=int, default=20261220, help="PRNG seed")
    args = ap.parse_args()

    rng = random.Random(args.seed)
    ref = ReferenceLibs()
    oracle = Oracle(args.binary)

    checks = 0
    try:
        # 1. XXH32 differential checks (one-shot + streaming inside oracle vs libxxhash.so.0)
        for i in range(args.cases):
            data = make_corpus_sample(rng, i)
            seed = 0 if i % 3 == 0 else rng.randrange(0, 1 << 32)
            got = oracle.xxh32(data, seed)
            exp = ref.xxh32(data, seed)
            if got != exp:
                raise AssertionError(f"XXH32 mismatch on case {i} (len={len(data)}, seed={seed:#x}): got={got:#x}, exp={exp:#x}")
            checks += 1

        # 2. Block format bidirectional differential checks
        for i in range(args.cases):
            data = make_corpus_sample(rng, i)

            # 2a. rattle-lz4 compress -> liblz4 decompress + rattle-lz4 decompress
            r_comp = oracle.blk_comp(data)
            c_dec = ref.block_decompress(r_comp, len(data) + 16)
            if c_dec != data:
                raise AssertionError(f"Block rattle->C mismatch on case {i} (len={len(data)})")
            ok, r_dec = oracle.blk_dec(r_comp, len(data))
            if not ok or r_dec != data:
                raise AssertionError(f"Block rattle->rattle mismatch on case {i} (len={len(data)})")

            # 2b. liblz4 compress -> rattle-lz4 decompress
            c_comp = ref.block_compress(data)
            ok2, r_dec2 = oracle.blk_dec(c_comp, len(data))
            if not ok2 or r_dec2 != data:
                raise AssertionError(f"Block C->rattle mismatch on case {i} (len={len(data)})")

            # 2c. literal-only verified codec -> liblz4 decompress + rattle-lz4 decompress
            if i < 150:
                lit_comp = oracle.blk_comp_lit(data)
                c_lit = ref.block_decompress(lit_comp, len(data) + 16)
                ok3, r_lit = oracle.blk_dec(lit_comp, len(data))
                if c_lit != data or not ok3 or r_lit != data:
                    raise AssertionError(f"Literal block mismatch on case {i} (len={len(data)})")
                checks += 1

            checks += 3

        # 3. Frame format v1.6.4 bidirectional differential checks (all flag combinations + multi-block)
        flag_combos = [
            (4, False, False, False),
            (4, False, True, False),
            (4, True, True, True),
            (5, False, True, True),
            (6, True, False, True),
            (7, True, True, False),
        ]
        for i in range(args.cases // 2):
            data = make_corpus_sample(rng, i)
            bid, bchk, cchk, csize = flag_combos[i % len(flag_combos)]

            # 3a. rattle-lz4 compress_frame -> liblz4 LZ4F_decompress + rattle-lz4 decompress_frame
            r_frm = oracle.frm_comp(data, bid, bchk, cchk, csize)
            c_dec = ref.frame_decompress(r_frm, len(data))
            if c_dec != data:
                raise AssertionError(f"Frame rattle->C mismatch on case {i} (len={len(data)}, opts={(bid, bchk, cchk, csize)})")
            ok, r_dec = oracle.frm_dec(r_frm, len(data))
            if not ok or r_dec != data:
                raise AssertionError(f"Frame rattle->rattle mismatch on case {i}")

            # 3b. liblz4 LZ4F_compressFrame -> rattle-lz4 decompress_frame
            c_frm = ref.frame_compress(data, bid, bchk, cchk, csize)
            ok2, r_dec2 = oracle.frm_dec(c_frm, len(data))
            if not ok2 or r_dec2 != data:
                raise AssertionError(f"Frame C->rattle mismatch on case {i} (len={len(data)}, opts={(bid, bchk, cchk, csize)})")

            checks += 3

        # 3c. Multi-block frames (> 64 KiB, triggers 2-3 blocks with mixed compressible/uncompressible)
        for mb_len in [65536, 65537, 131072, 140000]:
            mb_data = (b"rattle-lz4 multi-block verified frame! " * 2000)[: mb_len // 2] + rng.randbytes(mb_len - mb_len // 2)
            for bid, bchk, cchk, csize in [(4, True, True, True), (4, False, True, False)]:
                r_frm = oracle.frm_comp(mb_data, bid, bchk, cchk, csize)
                if ref.frame_decompress(r_frm, mb_len) != mb_data:
                    raise AssertionError(f"Multi-block rattle->C failed for len={mb_len}")
                c_frm = ref.frame_compress(mb_data, bid, bchk, cchk, csize)
                ok, r_dec = oracle.frm_dec(c_frm, mb_len)
                if not ok or r_dec != mb_data:
                    raise AssertionError(f"Multi-block C->rattle failed for len={mb_len}")
                checks += 2

        # 3d. Optional lz4 CLI bidirectional check (active in CI when lz4 CLI is installed)
        lz4_cli = shutil.which("lz4")
        if lz4_cli:
            for sample in [b"", b"hello from rattle-lz4 CLI interop!", b"ABCD" * 20000]:
                r_frm = oracle.frm_comp(sample, 4, True, True, True)
                p1 = subprocess.run([lz4_cli, "-d", "-c"], input=r_frm, capture_output=True, check=True)
                if p1.stdout != sample:
                    raise AssertionError("lz4 CLI failed to decompress rattle-lz4 frame")
                p2 = subprocess.run([lz4_cli, "-BI", "-c"], input=sample, capture_output=True, check=True)
                ok, r_dec = oracle.frm_dec(p2.stdout, len(sample))
                if not ok or r_dec != sample:
                    raise AssertionError("rattle-lz4 failed to decompress lz4 CLI frame")
                checks += 2

        # 4. Adversarial & fuzz corpus: zero panics, strict bomb safety (len(out) <= max_out)
        valid_blk = oracle.blk_comp(b"fuzz-seed-pattern-" * 40)
        valid_frm = oracle.frm_comp(b"fuzz-frame-pattern-" * 40, 4, True, True, True)

        for i in range(args.fuzz):
            mode = i % 5
            if mode == 0:
                # Pure random garbage
                garbage = rng.randbytes(rng.randint(0, 256))
            elif mode == 1:
                # Mutated valid block
                buf = bytearray(valid_blk)
                for _ in range(rng.randint(1, 4)):
                    buf[rng.randrange(len(buf))] ^= 1 << rng.randrange(8)
                garbage = bytes(buf)
            elif mode == 2:
                # Truncated valid block or frame
                src_v = valid_blk if i % 2 == 0 else valid_frm
                garbage = src_v[: rng.randrange(len(src_v))]
            elif mode == 3:
                # Mutated valid frame (must reject checksum/header tampering!)
                buf = bytearray(valid_frm)
                pos = rng.randrange(len(buf))
                buf[pos] ^= 1 << rng.randrange(8)
                garbage = bytes(buf)
            else:
                # Crafted decompression bomb / hostile varint / zero offset
                garbage = rng.choice([
                    b"\xF0" + b"\xFF" * rng.randint(1, 64),
                    b"\x1F" + b"A" + b"\x01\x00" + b"\xFF" * rng.randint(1, 64) + b"\x00\x50AAAAA",
                    b"\x10A\x00\x00\x50AAAAA",
                    b"\x10A\xFF\xFF\x50AAAAA",
                    b"\x04\x22\x4d\x18\x64\x40\xa7\xFF\xFF\xFF\x7F" + b"\x00" * 16,
                ])

            cap = rng.choice([0, 1, 16, 64, 1024])
            ok_b, res_b = oracle.blk_dec(garbage, cap)
            if ok_b and len(res_b) > cap:
                raise AssertionError(f"Block bomb safety violated: {len(res_b)} > {cap}")
            ok_f, res_f = oracle.frm_dec(garbage, cap)
            if ok_f and len(res_f) > cap:
                raise AssertionError(f"Frame bomb safety violated: {len(res_f)} > {cap}")
            if mode == 3 and ok_f:
                raise AssertionError("Mutated checksummed frame unexpectedly accepted!")
            checks += 2

        cli_note = " + lz4 CLI" if lz4_cli else ""
        print(f"PASS: {checks} differential and fuzz checks against liblz4 / libxxhash{cli_note} (0 mismatches, 0 panics)")
    finally:
        oracle.close()


if __name__ == "__main__":
    main()

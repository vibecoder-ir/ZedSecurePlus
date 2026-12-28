#!/usr/bin/env python3
"""ZedSecure+ delta update generator / applier (format ZDL1).

An APK is a signed zip: the v2/v3 signature covers every byte, so an
update reconstructed on-device must be *byte-identical* to the published
APK.  A naive block diff over the raw APK barely helps, because entries
are deflated: one changed byte in classes.dex makes the whole 5.5 MB
compressed stream diverge (measured 0% 1 KiB-block match v4->v5).

ZDL1 therefore has three ops over the raw old file:

  COPY    oldOffset, length          -- raw bytes from the installed APK
  INSERT  length, bytes              -- literal bytes (in the patch)
  DIFF    oldOffset, length, delta[] -- out[i] = old[oldOffset+i]+delta[i]
                                        (bsdiff-style; wins when a rebuilt
                                        .so/manifest differs in scattered
                                        bytes but keeps its layout)
  ENTRY   level, oldDataOffset, oldCompressedLen, oldMethod,
          newUncompressedLen, newCompressedLen, sub-ops...
                                     -- rebuild one zip entry: decompress
                                        the old entry, apply copy/insert
                                        sub-ops over the *uncompressed*
                                        content, recompress with zlib at
                                        `level` (0 = stored).  The
                                        generator only emits ENTRY when a
                                        zlib level reproduces the new
                                        entry's compressed bytes exactly
                                        (AGP/aapt2 use plain zlib, levels
                                        6 and 9 in practice); otherwise it
                                        falls back to INSERT of the raw
                                        entry span.  The applier verifies
                                        the final SHA-256, so a device
                                        whose zlib differs fails safe and
                                        the app offers the full APK.

File layout:
  "ZDL1" | varint oldSize | varint newSize | oldSha256[32] | newSha256[32]
         | varint toVersionCode | zlib(ops)
  ops: tag byte + varints (unsigned LEB128); 0x00 = END,
       0x01 = COPY, 0x02 = INSERT, 0x03 = ENTRY, 0x04 = DIFF.
  ENTRY sub-ops use COPY/INSERT/DIFF over the uncompressed old content
  and end with 0x00.

Usage:
  make_delta.py OLD.apk NEW.apk -o delta-<from8>-<to8>.patch
                [--manifest delta-manifest.json --tag merged-core-v1
                 --repo vibecoder-ir/ZedSecurePlus
                 --apk-name NAME.apk --version-code N --version-name X
                 --from-version-code N]
  make_delta.py apply OLD.apk delta.patch OUT.apk
  make_delta.py verify OLD.apk delta.patch NEW.apk
"""

import argparse
import hashlib
import json
import os
import struct
import sys
import zlib

MAGIC = b"ZDL1"
OP_END, OP_COPY, OP_INSERT, OP_ENTRY, OP_DIFF = 0, 1, 2, 3, 4


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


class Reader:
    def __init__(self, data: bytes):
        self.d, self.i = data, 0

    def byte(self) -> int:
        b = self.d[self.i]
        self.i += 1
        return b

    def varint(self) -> int:
        n = shift = 0
        while True:
            b = self.byte()
            n |= (b & 0x7F) << shift
            if not b & 0x80:
                return n
            shift += 7

    def take(self, n: int) -> bytes:
        out = self.d[self.i:self.i + n]
        if len(out) != n:
            raise ValueError("truncated patch")
        self.i += n
        return out


# ---------------------------------------------------------------- zip parse

class Entry:
    __slots__ = ("name", "method", "header_off", "data_off", "comp_len",
                 "uncomp_len", "crc")

    @property
    def span_end(self):
        return self.data_off + self.comp_len


def parse_zip(data: bytes):
    """Local entries in file order + offset where the tail (signing
    block / central directory / EOCD) starts.  Returns None if the file
    is not a plain zip we understand (data descriptors, zip64, ...)."""
    entries, off = [], 0
    while off + 30 <= len(data) and data[off:off + 4] == b"PK\x03\x04":
        (_sig, _ver, flags, method, _t, _d, crc, comp, uncomp,
         nlen, elen) = struct.unpack_from("<IHHHHHIIIHH", data, off)
        if flags & 0x08 or comp == 0xFFFFFFFF or uncomp == 0xFFFFFFFF:
            return None  # data descriptor / zip64: caller falls back
        name = data[off + 30:off + 30 + nlen].decode("utf-8", "replace")
        e = Entry()
        e.name, e.method, e.header_off = name, method, off
        e.data_off = off + 30 + nlen + elen
        e.comp_len, e.uncomp_len, e.crc = comp, uncomp, crc
        entries.append(e)
        off = e.span_end
    if not entries:
        return None
    return entries, off


def entry_uncompressed(data: bytes, e: Entry) -> bytes:
    raw = data[e.data_off:e.span_end]
    if e.method == 0:
        return raw
    if e.method == 8:
        return zlib.decompress(raw, -15)
    raise ValueError(f"unsupported method {e.method} for {e.name}")


def deflate_level_for(uncompressed: bytes, stored: bytes):
    """zlib level (1..9) whose raw deflate output is exactly `stored`,
    or None.  Cheap levels first is wrong here: AGP uses 6, aapt2 9,
    so try those first."""
    for level in (6, 9, 7, 8, 5, 4, 3, 2, 1):
        c = zlib.compressobj(level, zlib.DEFLATED, -15)
        if c.compress(uncompressed) + c.flush() == stored:
            return level
    return None


# ------------------------------------------------------- content block diff

def diff_content(old: bytes, new: bytes):
    """Greedy copy/insert ops turning `old` into `new`.
    Index old 4 KiB windows every 1 KiB; scan new every 256 bytes;
    extend matches both ways.  Returns list of (tag, offset, length)
    for COPY and (tag, bytes) for INSERT."""
    B, OLD_STEP, NEW_STEP = 4096, 1024, 256
    ops = []
    if not new:
        return ops
    index = {}
    if len(old) >= B:
        for i in range(0, len(old) - B + 1, OLD_STEP):
            index.setdefault(hash(old[i:i + B]), []).append(i)

    def extend(opos, npos, min_new_start):
        # returns (old_start, new_start, length) maximal match; never
        # extends back over bytes already emitted (that used to reject
        # every match after the first in a mostly-identical .so)
        back = 0
        while (opos - back - 1 >= 0 and npos - back - 1 >= min_new_start
               and old[opos - back - 1] == new[npos - back - 1]):
            back += 1
        fwd = B
        limit = min(len(old) - opos, len(new) - npos)
        while fwd < limit:
            step = min(65536, limit - fwd)
            if old[opos + fwd:opos + fwd + step] == new[npos + fwd:npos + fwd + step]:
                fwd += step
            else:
                while fwd < limit and old[opos + fwd] == new[npos + fwd]:
                    fwd += 1
                break
        return opos - back, npos - back, back + fwd

    pos = 0          # new bytes already emitted
    scan = 0         # next new offset to probe
    while scan + B <= len(new):
        cands = index.get(hash(new[scan:scan + B]))
        best = None
        if cands:
            for opos in cands[:8]:
                m = extend(opos, scan, pos)
                if m[1] >= pos and (best is None or m[2] > best[2]):
                    best = m
        if best and best[2] >= B and best[1] - pos < best[2]:
            o_start, n_start, length = best
            if n_start > pos:
                ops.append((OP_INSERT, new[pos:n_start]))
            ops.append((OP_COPY, o_start, length))
            pos = n_start + length
            scan = pos
        else:
            scan += NEW_STEP
    if pos < len(new):
        # tail shorter than one block: still try to copy it whole
        tail = new[pos:]
        at = old.find(tail) if len(tail) >= 64 else -1
        if at >= 0:
            ops.append((OP_COPY, at, len(tail)))
        else:
            ops.append((OP_INSERT, tail))
    # merge adjacent inserts / contiguous copies
    merged = []
    for op in ops:
        if merged and op[0] == OP_INSERT and merged[-1][0] == OP_INSERT:
            merged[-1] = (OP_INSERT, merged[-1][1] + op[1])
        elif (merged and op[0] == OP_COPY and merged[-1][0] == OP_COPY
              and merged[-1][1] + merged[-1][2] == op[1]):
            merged[-1] = (OP_COPY, merged[-1][1], merged[-1][2] + op[2])
        else:
            merged.append(op)
    return merged


def encode_ops(ops) -> bytes:
    out = bytearray()
    for op in ops:
        if op[0] == OP_COPY:
            out.append(OP_COPY)
            out += varint(op[1]) + varint(op[2])
        elif op[0] == OP_INSERT:
            out.append(OP_INSERT)
            out += varint(len(op[1])) + op[1]
        elif op[0] == OP_DIFF:
            out.append(OP_DIFF)
            out += varint(op[1]) + varint(len(op[2])) + op[2]
        elif op[0] == OP_ENTRY:
            (_t, level, old_off, old_len, old_method,
             new_uncomp_len, new_comp_len, sub_ops) = op
            out.append(OP_ENTRY)
            out.append(level)
            out += varint(old_off) + varint(old_len)
            out.append(old_method)
            out += varint(new_uncomp_len) + varint(new_comp_len)
            out += encode_ops(sub_ops)
            out.append(OP_END)
    return bytes(out)


# ------------------------------------------------------------------ generate

def generate(old: bytes, new: bytes, to_version_code: int) -> bytes:
    ops = []
    parsed_old, parsed_new = parse_zip(old), parse_zip(new)
    if parsed_old and parsed_new:
        old_entries, old_tail = parsed_old
        new_entries, new_tail = parsed_new
        by_name = {}
        for e in old_entries:
            by_name.setdefault(e.name, e)
        cursor = 0  # offset in new file already emitted
        for e in new_entries:
            if e.header_off > cursor:  # alignment gap before this entry
                gap = new[cursor:e.header_off]
                at = old.find(gap) if len(gap) >= 64 else -1
                ops.append((OP_COPY, at, len(gap)) if at >= 0
                           else (OP_INSERT, gap))
            o = by_name.get(e.name)
            new_span = new[e.header_off:e.span_end]
            if o is not None and old[o.header_off:o.span_end] == new_span:
                ops.append((OP_COPY, o.header_off, len(new_span)))
            elif o is not None and o.method in (0, 8) and e.method in (0, 8):
                new_uncomp = entry_uncompressed(new, e)
                stored = new[e.data_off:e.span_end]
                if e.method == 0:
                    level = 0
                else:
                    level = deflate_level_for(new_uncomp, stored)
                if level is not None:
                    # header+name+extra verbatim (crc/sizes/alignment),
                    # then rebuild the data from the old entry content.
                    ops.append((OP_INSERT, new[e.header_off:e.data_off]))
                    old_uncomp = entry_uncompressed(old, o)
                    sub = diff_content(old_uncomp, new_uncomp)
                    n = min(len(old_uncomp), len(new_uncomp))
                    if n >= 4096:
                        delta = bytes((new_uncomp[i] - old_uncomp[i]) & 0xFF
                                      for i in range(n))
                        alt = [(OP_DIFF, 0, delta)]
                        if len(new_uncomp) > n:
                            alt.append((OP_INSERT, new_uncomp[n:]))
                        if (len(zlib.compress(encode_ops(alt), 9))
                                < len(zlib.compress(encode_ops(sub), 9))):
                            sub = alt
                    ops.append((OP_ENTRY, level, o.data_off, o.comp_len,
                                o.method, e.uncomp_len, e.comp_len, sub))
                else:
                    ops.append((OP_INSERT, new_span))
            else:
                ops.append((OP_INSERT, new_span))
            cursor = e.span_end
        if cursor < len(new):  # signing block + central directory + EOCD
            tail = new[cursor:]
            # The tail is mostly the old tail with shifted offsets; a
            # content diff against the old tail keeps it small (the
            # signature itself is incompressible but only a few KiB).
            sub = diff_content(old[old_tail:], tail)
            for op in sub:
                if op[0] == OP_COPY:
                    ops.append((OP_COPY, old_tail + op[1], op[2]))
                else:
                    ops.append(op)
    else:
        ops = diff_content(old, new)

    # merge adjacent inserts / contiguous copies at top level too
    merged = []
    for op in ops:
        if merged and op[0] == OP_INSERT and merged[-1][0] == OP_INSERT:
            merged[-1] = (OP_INSERT, merged[-1][1] + op[1])
        elif (merged and op[0] == OP_COPY and merged[-1][0] == OP_COPY
              and merged[-1][1] + merged[-1][2] == op[1]):
            merged[-1] = (OP_COPY, merged[-1][1], merged[-1][2] + op[2])
        else:
            merged.append(op)

    header = (MAGIC + varint(len(old)) + varint(len(new))
              + sha256(old) + sha256(new) + varint(to_version_code))
    return header + zlib.compress(encode_ops(merged) + bytes([OP_END]), 9)


# --------------------------------------------------------------------- apply

def apply_patch(old: bytes, patch: bytes) -> bytes:
    if patch[:4] != MAGIC:
        raise ValueError("not a ZDL1 patch")
    r = Reader(patch[4:])
    old_size, new_size = r.varint(), r.varint()
    old_sha, new_sha = r.take(32), r.take(32)
    r.varint()  # toVersionCode
    if len(old) != old_size or sha256(old) != old_sha:
        raise ValueError("patch does not match the installed APK")
    ops = Reader(zlib.decompress(patch[4 + r.i:]))
    out = bytearray()
    while True:
        tag = ops.byte()
        if tag == OP_END:
            break
        if tag == OP_COPY:
            off, length = ops.varint(), ops.varint()
            out += old[off:off + length]
            if len(out) > new_size:
                raise ValueError("patch overruns new size")
        elif tag == OP_INSERT:
            out += ops.take(ops.varint())
        elif tag == OP_DIFF:
            off, length = ops.varint(), ops.varint()
            delta = ops.take(length)
            out += bytes((old[off + i] + delta[i]) & 0xFF
                         for i in range(length))
        elif tag == OP_ENTRY:
            level = ops.byte()
            old_off, old_len = ops.varint(), ops.varint()
            old_method = ops.byte()
            new_uncomp_len, new_comp_len = ops.varint(), ops.varint()
            raw_old = old[old_off:old_off + old_len]
            old_uncomp = raw_old if old_method == 0 else zlib.decompress(raw_old, -15)
            content = bytearray()
            while True:
                stag = ops.byte()
                if stag == OP_END:
                    break
                if stag == OP_COPY:
                    off, length = ops.varint(), ops.varint()
                    content += old_uncomp[off:off + length]
                elif stag == OP_INSERT:
                    content += ops.take(ops.varint())
                elif stag == OP_DIFF:
                    off, length = ops.varint(), ops.varint()
                    delta = ops.take(length)
                    content += bytes((old_uncomp[off + i] + delta[i]) & 0xFF
                                     for i in range(length))
                else:
                    raise ValueError(f"bad sub-op {stag}")
            if len(content) != new_uncomp_len:
                raise ValueError("entry content length mismatch")
            if level == 0:
                rebuilt = bytes(content)
            else:
                c = zlib.compressobj(level, zlib.DEFLATED, -15)
                rebuilt = c.compress(bytes(content)) + c.flush()
            if len(rebuilt) != new_comp_len:
                raise ValueError("rebuilt entry length mismatch "
                                 "(zlib version difference?)")
            out += rebuilt
        else:
            raise ValueError(f"bad op {tag}")
    if len(out) != new_size or sha256(bytes(out)) != new_sha:
        raise ValueError("reconstructed APK SHA-256 mismatch")
    return bytes(out)


# ----------------------------------------------------------------------- CLI

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("args", nargs="+",
                    help="OLD NEW | apply OLD PATCH OUT | verify OLD PATCH NEW")
    ap.add_argument("-o", "--out", help="patch output path")
    ap.add_argument("--manifest", help="delta-manifest.json to write/update")
    ap.add_argument("--tag", default="merged-core-v1")
    ap.add_argument("--repo", default="vibecoder-ir/ZedSecurePlus")
    ap.add_argument("--apk-name", help="release asset name of NEW apk")
    ap.add_argument("--version-code", type=int, default=0)
    ap.add_argument("--version-name", default="")
    ap.add_argument("--from-version-code", type=int, default=0)
    a = ap.parse_args(argv)

    if a.args[0] == "apply":
        old = open(a.args[1], "rb").read()
        patch = open(a.args[2], "rb").read()
        out = apply_patch(old, patch)
        open(a.args[3], "wb").write(out)
        print(f"applied: {len(out)} bytes sha256={sha256(out).hex()}")
        return 0
    if a.args[0] == "verify":
        old = open(a.args[1], "rb").read()
        patch = open(a.args[2], "rb").read()
        new = open(a.args[3], "rb").read()
        ok = apply_patch(old, patch) == new
        print("verify:", "OK" if ok else "MISMATCH")
        return 0 if ok else 1

    old_path, new_path = a.args[0], a.args[1]
    old, new = open(old_path, "rb").read(), open(new_path, "rb").read()
    old_sha, new_sha = sha256(old).hex(), sha256(new).hex()
    patch = generate(old, new, a.version_code)
    # self-check before writing anything: roundtrip must be byte-exact
    if apply_patch(old, patch) != new:
        print("ERROR: roundtrip mismatch, refusing to write patch",
              file=sys.stderr)
        return 1
    out_path = a.out or f"delta-{old_sha[:8]}-{new_sha[:8]}.patch"
    open(out_path, "wb").write(patch)
    print(f"old {len(old)} {old_sha}")
    print(f"new {len(new)} {new_sha}")
    print(f"patch {len(patch)} bytes ({len(patch) / len(new):.2%} of APK) "
          f"-> {out_path}")

    if a.manifest:
        base = f"https://github.com/{a.repo}/releases/download/{a.tag}"
        apk_name = a.apk_name or os.path.basename(new_path)
        manifest = {}
        if os.path.exists(a.manifest):
            manifest = json.load(open(a.manifest))
        deltas = [d for d in manifest.get("deltas", [])
                  if d.get("toSha256") == new_sha
                  and d.get("fromSha256") != old_sha]
        deltas.append({
            "fromSha256": old_sha,
            "fromVersionCode": a.from_version_code,
            "toSha256": new_sha,
            "name": os.path.basename(out_path),
            "size": len(patch),
            "sha256": sha256(patch).hex(),
            "url": f"{base}/{os.path.basename(out_path)}",
        })
        manifest = {
            "schema": 1,
            "tag": a.tag,
            "versionCode": a.version_code,
            "versionName": a.version_name,
            "apk": {
                "name": apk_name,
                "size": len(new),
                "sha256": new_sha,
                "url": f"{base}/{apk_name}",
            },
            "deltas": deltas,
        }
        with open(a.manifest, "w") as f:
            json.dump(manifest, f, indent=2)
            f.write("\n")
        print(f"manifest -> {a.manifest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

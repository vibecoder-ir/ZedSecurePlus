# Delta updates (ZDL1)

The merged-core APK is ~160 MB; most of it (native cores) does not change
between builds. Instead of re-downloading the whole APK, the app downloads
a small patch, rebuilds the new APK from the installed one
(`applicationInfo.sourceDir`), verifies it, and installs it through
PackageInstaller.

## Why not a plain block diff?

An APK's v2/v3 signature covers every byte, so the reconstruction must be
byte-identical to the published APK. Entries are deflated, and one changed
byte in `classes.dex` makes its whole compressed stream diverge — measured
0% 1 KiB-block match between the v4 and v5 APKs, and a raw copy/insert
patch came to ~15 MB. ZDL1 instead rebuilds changed zip entries from
their *uncompressed* content:

- `COPY oldOffset,length` — raw bytes from the installed APK
  (unchanged entries, most of the file).
- `INSERT length,bytes` — literal bytes carried in the patch.
- `DIFF oldOffset,length,delta[]` — `out[i] = old[oldOffset+i] + delta[i]`
  (bsdiff-style; wins for rebuilt `.so` files that keep their layout).
- `ENTRY level,oldDataOffset,oldCompressedLen,oldMethod,
  newUncompressedLen,newCompressedLen, sub-ops…` — inflate the old entry,
  apply COPY/INSERT/DIFF sub-ops over the uncompressed content, deflate
  at `level` (0 = stored). The generator only emits ENTRY when a zlib
  level reproduces the published entry's compressed bytes exactly
  (AGP uses level 6, aapt2 level 9); otherwise it inserts the raw entry.

The op stream is zlib-packed after a header
(`ZDL1 | oldSize | newSize | oldSha256 | newSha256 | toVersionCode`).
The applier (`core/update/DeltaPatch.kt`, pure java.io/java.util.zip)
checks the installed APK's SHA-256 before starting and the rebuilt APK's
SHA-256 before returning; `DeltaUpdater` additionally checks package
name, versionCode, and that the signing certificate matches the installed
app. Any mismatch → nothing is installed and the UI offers the full
download. That also makes a device whose zlib emits different bytes fail
safe instead of installing a corrupt APK.

Measured v4 → v5 (166,775,329 → 166,775,233 bytes):
**patch 5,672,744 bytes (3.40%)**, roundtrip byte-exact. The floor is
`classes.dex`: a rebuild renumbers string/type ids, so ~5.5 MB of literal
dex is unavoidable with copy/insert/diff ops; everything else
(libgeph.so, manifest, signing block, central directory) deltas to
~0.15 MB combined.

## Release layout

The rolling release `merged-core-v1` in `vibecoder-ir/ZedSecurePlus`
carries:

- the full APK asset,
- `delta-<fromSha8>-<toSha8>.patch` per supported previous build,
- `delta-manifest.json`:

```json
{
  "schema": 1,
  "tag": "merged-core-v1",
  "versionCode": 42,
  "versionName": "3.3.0",
  "apk": { "name": "….apk", "size": 166775233, "sha256": "…", "url": "…" },
  "deltas": [
    { "fromSha256": "…", "fromVersionCode": 41, "toSha256": "…",
      "name": "delta-xxxxxxxx-yyyyyyyy.patch", "size": 5672744,
      "sha256": "…", "url": "…" }
  ]
}
```

The app picks the delta whose `fromSha256` equals the SHA-256 of the
installed APK; no match → full-APK download in-app (still SHA-256 +
certificate verified). `versionCode` must increase for an update to be
offered, so bump `zedsecure.versionCode` in `gradle.properties` per
merged-core build.

## Generating a delta

CI: run the **delta-release** workflow
(`.github/workflows/delta-release.yml`) with the new/previous APK asset
names; it downloads both from the release, generates + self-verifies the
patch, updates the manifest (keeping deltas for other previous builds
that target the same APK), and uploads patch + manifest.

Locally:

```sh
python3 tools/delta/make_delta.py OLD.apk NEW.apk \
  -o delta-<from8>-<to8>.patch \
  --manifest delta-manifest.json --tag merged-core-v1 \
  --repo vibecoder-ir/ZedSecurePlus --apk-name NEW.apk \
  --version-code N --version-name X --from-version-code M
python3 tools/delta/make_delta.py verify OLD.apk delta-….patch NEW.apk
python3 tools/delta/make_delta.py apply  OLD.apk delta-….patch OUT.apk
```

Generation refuses to write a patch whose roundtrip is not byte-exact.

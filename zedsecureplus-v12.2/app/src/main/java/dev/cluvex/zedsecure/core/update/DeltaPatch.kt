package dev.cluvex.zedsecure.core.update

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.util.zip.Deflater
import java.util.zip.Inflater
import java.util.zip.InflaterInputStream

/**
 * Applier for the ZDL1 delta format produced by tools/delta/make_delta.py.
 *
 * Pure java.io / java.util.zip, no Android APIs, so it stays testable on
 * the JVM.  The reconstructed APK must be byte-identical to the signed
 * release APK (the v2/v3 signature covers every byte), so [apply]
 * verifies the old APK's SHA-256 before starting and the new APK's
 * SHA-256 before returning; any mismatch throws and the caller deletes
 * the output and falls back to the full download.
 *
 * Ops (tag byte + unsigned LEB128 varints), whole op stream zlib-packed:
 *   0x00 END, 0x01 COPY oldOffset,length, 0x02 INSERT length,bytes,
 *   0x03 ENTRY level,oldDataOffset,oldCompressedLen,oldMethod,
 *        newUncompressedLen,newCompressedLen, sub-ops..., 0x00
 *   0x04 DIFF oldOffset,length,delta[length]  (out = old + delta mod 256)
 * ENTRY rebuilds one zip entry: inflate the old entry, apply sub-ops
 * (COPY/INSERT/DIFF over the uncompressed content), deflate at `level`
 * (0 = stored).  The generator only emits ENTRY when a zlib level
 * reproduces the published entry bytes exactly; if this device's zlib
 * produces different bytes the final SHA-256 check fails safe.
 */
object DeltaPatch {

    class DeltaException(message: String) : IOException(message)

    data class Header(
        val oldSize: Long,
        val newSize: Long,
        val oldSha256: String,
        val newSha256: String,
        val toVersionCode: Long,
    )

    private const val OP_END = 0
    private const val OP_COPY = 1
    private const val OP_INSERT = 2
    private const val OP_ENTRY = 3
    private const val OP_DIFF = 4

    private const val BUFFER = 64 * 1024

    fun readHeader(patch: File): Header =
        FileInputStream(patch).use { input ->
            val magic = ByteArray(4)
            readFully(input, magic)
            if (!magic.contentEquals(byteArrayOf('Z'.code.toByte(), 'D'.code.toByte(), 'L'.code.toByte(), '1'.code.toByte()))) {
                throw DeltaException("not a ZDL1 patch")
            }
            val oldSize = readVarint(input)
            val newSize = readVarint(input)
            val oldSha = ByteArray(32).also { readFully(input, it) }
            val newSha = ByteArray(32).also { readFully(input, it) }
            Header(oldSize, newSize, oldSha.toHex(), newSha.toHex(), readVarint(input))
        }

    /**
     * Reconstruct the new APK at [out] from [oldApk] + [patch].
     * [progress] receives 0f..1f of newSize written.
     * Throws [DeltaException] on any mismatch; [out] may be partial then.
     */
    fun apply(oldApk: File, patch: File, out: File, progress: (Float) -> Unit = {}) {
        val header = readHeader(patch)
        if (oldApk.length() != header.oldSize) {
            throw DeltaException("patch is for a different installed APK (size)")
        }
        if (sha256Hex(oldApk) != header.oldSha256) {
            throw DeltaException("patch is for a different installed APK (sha256)")
        }
        val digest = MessageDigest.getInstance("SHA-256")
        var written = 0L
        RandomAccessFile(oldApk, "r").use { old ->
            FileInputStream(patch).use { patchIn ->
                skipHeader(patchIn)
                val ops = BufferedInputStream(InflaterInputStream(patchIn), BUFFER)
                BufferedOutputStream(FileOutputStream(out), BUFFER).use { sink ->
                    val counting = object : OutputStream() {
                        override fun write(b: Int) {
                            sink.write(b); digest.update(b.toByte()); written++
                        }
                        override fun write(b: ByteArray, off: Int, len: Int) {
                            sink.write(b, off, len); digest.update(b, off, len); written += len
                            if (written > header.newSize) throw DeltaException("patch overruns new size")
                            progress((written.toFloat() / header.newSize).coerceIn(0f, 1f))
                        }
                    }
                    applyOps(ops, old, counting, topLevel = true)
                }
            }
        }
        if (written != header.newSize) throw DeltaException("reconstructed size mismatch")
        if (digest.digest().toHex() != header.newSha256) {
            throw DeltaException("reconstructed APK SHA-256 mismatch")
        }
        progress(1f)
    }

    /** Apply COPY/INSERT/DIFF(/ENTRY at top level) until OP_END. */
    private fun applyOps(ops: InputStream, old: RandomAccessFile, out: OutputStream, topLevel: Boolean) {
        val buf = ByteArray(BUFFER * 2) // second half holds DIFF deltas
        while (true) {
            when (val tag = ops.read()) {
                OP_END -> return
                OP_COPY -> copyFrom(old, readVarint(ops), readVarint(ops), out, buf)
                OP_INSERT -> copyFrom(ops, readVarint(ops), out, buf)
                OP_DIFF -> {
                    val offset = readVarint(ops)
                    var remaining = readVarint(ops)
                    old.seek(offset)
                    while (remaining > 0) {
                        val n = minOf(remaining, BUFFER.toLong()).toInt()
                        old.readFully(buf, 0, n)
                        readFully(ops, buf, BUFFER, n) // delta into second half
                        for (i in 0 until n) {
                            buf[i] = (buf[i] + buf[BUFFER + i]).toByte()
                        }
                        out.write(buf, 0, n)
                        remaining -= n
                    }
                }
                OP_ENTRY -> {
                    if (!topLevel) throw DeltaException("nested ENTRY op")
                    applyEntry(ops, old, out)
                }
                -1 -> throw DeltaException("truncated patch")
                else -> throw DeltaException("bad op $tag")
            }
        }
    }

    private fun applyEntry(ops: InputStream, old: RandomAccessFile, out: OutputStream) {
        val level = ops.read()
        if (level !in 0..9) throw DeltaException("bad deflate level $level")
        val oldOffset = readVarint(ops)
        val oldCompressedLen = readVarint(ops)
        val oldMethod = ops.read()
        val newUncompressedLen = readVarint(ops)
        val newCompressedLen = readVarint(ops)

        // Inflate the old entry to a temp file: sub-op COPY/DIFF need
        // random access to the uncompressed content (up to ~26 MB).
        val tmp = File.createTempFile("zdl-entry", ".bin")
        try {
            RandomAccessFile(tmp, "rw").use { oldContent ->
                old.seek(oldOffset)
                val raw = BoundedInputStream(old, oldCompressedLen)
                val source: InputStream = when (oldMethod) {
                    0 -> raw
                    8 -> InflaterInputStream(raw, Inflater(true))
                    else -> throw DeltaException("unsupported zip method $oldMethod")
                }
                BufferedOutputStream(FileOutputStream(tmp), BUFFER).use { sink ->
                    source.copyTo(sink, BUFFER)
                }

                var producedUncompressed = 0L
                var producedCompressed = 0L
                val deflater = if (level == 0) null else Deflater(level, true)
                try {
                    val contentOut = object : OutputStream() {
                        private val chunk = ByteArray(BUFFER)
                        override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)
                        override fun write(b: ByteArray, off: Int, len: Int) {
                            producedUncompressed += len
                            if (producedUncompressed > newUncompressedLen) {
                                throw DeltaException("entry content overruns")
                            }
                            if (deflater == null) {
                                out.write(b, off, len)
                                producedCompressed += len
                            } else {
                                deflater.setInput(b, off, len)
                                while (!deflater.needsInput()) {
                                    val n = deflater.deflate(chunk)
                                    if (n > 0) {
                                        out.write(chunk, 0, n)
                                        producedCompressed += n
                                    }
                                }
                            }
                        }
                    }
                    applyOps(ops, oldContent, contentOut, topLevel = false)
                    if (deflater != null) {
                        deflater.finish()
                        val chunk = ByteArray(BUFFER)
                        while (!deflater.finished()) {
                            val n = deflater.deflate(chunk)
                            if (n > 0) {
                                out.write(chunk, 0, n)
                                producedCompressed += n
                            }
                        }
                    }
                } finally {
                    deflater?.end()
                }
                if (producedUncompressed != newUncompressedLen) {
                    throw DeltaException("entry content length mismatch")
                }
                if (producedCompressed != newCompressedLen) {
                    throw DeltaException(
                        "rebuilt entry length mismatch (zlib version difference?)",
                    )
                }
            }
        } finally {
            tmp.delete()
        }
    }

    private fun copyFrom(old: RandomAccessFile, offset: Long, length: Long, out: OutputStream, buf: ByteArray) {
        old.seek(offset)
        var remaining = length
        while (remaining > 0) {
            val n = minOf(remaining, buf.size.toLong()).toInt()
            old.readFully(buf, 0, n)
            out.write(buf, 0, n)
            remaining -= n
        }
    }

    private fun copyFrom(input: InputStream, length: Long, out: OutputStream, buf: ByteArray) {
        var remaining = length
        while (remaining > 0) {
            val n = minOf(remaining, buf.size.toLong()).toInt()
            readFully(input, buf, 0, n)
            out.write(buf, 0, n)
            remaining -= n
        }
    }

    private class BoundedInputStream(
        private val file: RandomAccessFile,
        private var remaining: Long,
    ) : InputStream() {
        override fun read(): Int {
            if (remaining <= 0) return -1
            remaining--
            return file.read()
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (remaining <= 0) return -1
            val n = file.read(b, off, minOf(len.toLong(), remaining).toInt())
            if (n > 0) remaining -= n
            return n
        }
    }

    private fun skipHeader(input: InputStream) {
        val magic = ByteArray(4)
        readFully(input, magic)
        readVarint(input); readVarint(input)
        readFully(input, ByteArray(64))
        readVarint(input)
    }

    private fun readVarint(input: InputStream): Long {
        var result = 0L
        var shift = 0
        while (true) {
            val b = input.read()
            if (b < 0) throw DeltaException("truncated patch")
            result = result or ((b and 0x7F).toLong() shl shift)
            if (b and 0x80 == 0) return result
            shift += 7
            if (shift > 63) throw DeltaException("varint too long")
        }
    }

    private fun readFully(input: InputStream, buf: ByteArray) = readFully(input, buf, 0, buf.size)

    private fun readFully(input: InputStream, buf: ByteArray, off: Int, len: Int) {
        var done = 0
        while (done < len) {
            val n = input.read(buf, off + done, len - done)
            if (n < 0) throw DeltaException("truncated patch")
            done += n
        }
    }

    fun sha256Hex(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { input ->
            val buf = ByteArray(BUFFER)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                digest.update(buf, 0, n)
            }
        }
        return digest.digest().toHex()
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
}

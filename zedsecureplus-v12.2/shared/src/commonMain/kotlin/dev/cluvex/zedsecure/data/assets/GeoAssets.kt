package dev.cluvex.zedsecure.data.assets

import dev.cluvex.zedsecure.domain.model.GeoFilesSource

data class GeoAsset(
    val name: String,
    val present: Boolean,
    val sizeBytes: Long,
    val updatedAt: Long,
    val source: GeoFilesSource? = null,
    val imported: Boolean = false,
)

/** A user-added .dat file sitting next to geoip.dat/geosite.dat in the asset dir. */
data class CustomAssetFile(
    val name: String,
    val sizeBytes: Long,
    val updatedAt: Long,
)

interface GeoAssets {
    val unmetered: Boolean get() = true

    fun state(): List<GeoAsset>

    fun allPresent(): Boolean

    suspend fun installBundled(source: GeoFilesSource, names: List<String>): Boolean = false

    suspend fun download(source: GeoFilesSource, names: List<String> = FILES): Boolean

    suspend fun importBytes(bytes: ByteArray, name: String): Boolean

    /** True when this platform can store extra user .dat files beside the geo files. */
    val supportsCustomFiles: Boolean get() = false

    /** User-added .dat files (never geoip.dat/geosite.dat), newest first. */
    fun customFiles(): List<CustomAssetFile> = emptyList()

    /**
     * Adds [bytes] as an extra asset file named [name]. Additive: geoip.dat and
     * geosite.dat are never touched. An existing custom file with the same name
     * is only replaced when [overwrite] is true (explicit user confirmation).
     */
    suspend fun importCustom(bytes: ByteArray, name: String, overwrite: Boolean): Boolean = false

    /** Removes one user-added file. Reserved geo names are refused. */
    suspend fun deleteCustom(name: String): Boolean = false

    companion object {
        const val GEOIP = "geoip.dat"
        const val GEOSITE = "geosite.dat"
        val FILES = listOf(GEOIP, GEOSITE)
        const val MAX_CUSTOM_BYTES = 256L * 1024 * 1024

        fun isReservedName(name: String): Boolean = name.lowercase() in FILES

        /**
         * Returns a safe stored name for a user file, or null only when
         * nothing usable remains / the name is reserved. PattNG accepts
         * whatever file the user picks, so we do too: original name is
         * kept as-is (spaces, Persian, +, (), [], @, # ...), a missing
         * .dat suffix is appended, and only path separators / control
         * characters / trailing dots are stripped (traversal safety).
         */
        fun sanitizeCustomName(raw: String): String? {
            var base = raw.substringAfterLast('/').substringAfterLast('\\')
                .filter { it.code >= 0x20 && it.code != 0x7f }
                .trim().trimEnd('.', ' ')
            if (base.isEmpty() || base == "." || base == "..") return null
            if (isReservedName(base)) return null
            if (!base.lowercase().endsWith(".dat")) base += ".dat"
            // Cap at 200 UTF-8 bytes (filesystem limit is 255) keeping .dat.
            var stem = base.dropLast(4).trimEnd('.', ' ')
            if (stem.isEmpty()) return null
            while (stem.encodeToByteArray().size > 196) stem = stem.dropLast(1)
            stem = stem.trimEnd('.', ' ')
            if (stem.isEmpty()) return null
            val result = stem + ".dat"
            if (isReservedName(result)) return null
            return result
        }

        /**
         * Prefill for the name field: keeps the picked name when it is safe and
         * free; a geoip/geosite pick becomes my-geoip.dat/my-geosite.dat and a
         * collision with an existing custom file gets -2, -3, ... so the file
         * is always ADDED, never silently replacing anything.
         */
        fun suggestedCustomName(raw: String, existing: Set<String>): String {
            val base = raw.substringAfterLast('/').substringAfterLast('\\').trim()
            val first = sanitizeCustomName(base)
                ?: if (isReservedName(base)) "my-${base.lowercase()}" else "myfile.dat"
            if (existing.none { it.equals(first, ignoreCase = true) }) return first
            val stem = first.dropLast(4)
            var n = 2
            while (existing.any { it.equals("$stem-$n.dat", ignoreCase = true) }) n++
            return "$stem-$n.dat"
        }
    }
}

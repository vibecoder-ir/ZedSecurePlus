package dev.cluvex.zedsecure.domain.config

/**
 * Post-quantum TLS strengthening (v12), default-safe:
 *
 *  - Opt-in only (AppSettings.pqTlsPreference, default OFF): with it
 *    off, every built config is byte-identical to before, so
 *    existing configs keep connecting exactly as they did.
 *  - On: X25519MLKEM768 is preferred in curvePreferences, with the
 *    profile's own curves (or classical X25519/P-256/P-384) kept
 *    after it. TLS negotiates: a server without ML-KEM simply picks
 *    a classical group. A core too old to know the curve name may
 *    refuse the config — that is why this is opt-in, not forced.
 *  - VLESS ML-KEM encryption is NEVER invented here: it needs a
 *    server-side key the profile must already carry
 *    (ServerConfig.encryption from the link). We preserve it
 *    verbatim and never downgrade it to "none", and never add an
 *    insecure fallback for a lane or main that fails PQ.
 *  - Reality/ECH: no defaults are fabricated. ECH config lists and
 *    Reality keys come from the profile or not at all; mldsa65Verify
 *    is preserved when present.
 */
object PqTls {
    const val MLKEM_CURVE = "X25519MLKEM768"

    val CLASSICAL_FALLBACK = listOf("X25519", "P-256", "P-384")

    /**
     * Curve list to emit, or null to emit nothing (preference off
     * and the profile set no curves — the legacy shape).
     */
    fun curvePreferences(profileCurves: String?, pqEnabled: Boolean): List<String>? {
        val own = profileCurves?.split(",")?.map(String::trim)?.filter { it.isNotEmpty() }
            .orEmpty()
        if (!pqEnabled) return own.takeIf { it.isNotEmpty() }
        val rest = own.ifEmpty { CLASSICAL_FALLBACK }
            .filterNot { it.equals(MLKEM_CURVE, ignoreCase = true) }
        return listOf(MLKEM_CURVE) + rest
    }

    /** True when a VLESS encryption string is an ML-KEM form the
     *  profile itself supplied (server-supported opt-in). */
    fun isMlkemEncryption(encryption: String): Boolean =
        encryption.lowercase().contains("mlkem")
}

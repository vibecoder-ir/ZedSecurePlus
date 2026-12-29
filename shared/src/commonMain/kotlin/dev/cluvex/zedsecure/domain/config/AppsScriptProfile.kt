package dev.cluvex.zedsecure.domain.config

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * Google Apps Script relay profile: Zyrln (ajavadinezhad/zyrln, MIT)
 * and MasterHttpRelay share the same wire shape — a deployed Apps
 * Script web app ("Anyone" access) whose AUTH_KEY the client sends
 * with every request, reached domain-fronted through a Google host
 * (SNI/Host split: TLS to [frontDomain], HTTP Host script.google.com).
 *
 * Two data planes exist upstream and both are implemented in
 * AppsScriptController:
 *  - tunnel: raw TCP ops (open/tx/rx/close, base64 data) forwarded by
 *    the script to a VPS/Cloudflare exit. Only Zyrln scripts with an
 *    exit configured answer these; a plain MasterHttpRelay script
 *    cannot, which is why [MODE_AUTO] falls back to fetch.
 *  - fetch: the script UrlFetchApp-fetches one HTTP request per call
 *    and returns {s,h,b}. HTTPS destinations are terminated locally
 *    (MITM with the in-app CA), so this mode needs the CA installed
 *    in Android and only carries HTTP(S) — no UDP, no raw TCP.
 *
 * [scriptUrl] is the full https://script.google.com/macros/s/<id>/exec
 * URL; a bare deployment id is accepted and expanded by [normalized].
 * [authKey] is the script's AUTH_KEY. It lives in the profile like a
 * VLESS uuid does — share/export carries it, treat it as a secret.
 */
@Serializable
data class AppsScriptProfile(
    val kind: String = KIND_ZYRLN,
    val scriptUrl: String = "",
    val authKey: String = "",
    val frontDomain: String = DEFAULT_FRONT,
    val mode: String = MODE_AUTO,
    // mhrv-rs v1.9.38 settings (MasterHttpRelay), all effective.
    val mhrMode: String = MHR_MODE_MITM,
    val googleIp: String = DEFAULT_GOOGLE_IP,
    val enabledSnis: List<String> = DEFAULT_SNI_POOL,
    val customSnis: List<String> = emptyList(),
    val verifyUpstreamTls: Boolean = true,
    // v29: default ON — A54-proven YouTube only loads through the
    // relay; the direct SNI-rewrite path fails. A stored explicit
    // false is preserved (serialization), only new/reset/import
    // profiles get the default.
    val youtubeThroughRelay: Boolean = true,
    val logLevel: String = "info",
    val parallelRelay: Int = 2,
    val blockQuic: Boolean = true,
    val blockStunTurn: Boolean = true,
    val blockDoh: Boolean = true,
    val bypassDoh: Boolean = false,
    val coalesceStepMs: Int = 10,
    val coalesceMaxMs: Int = 1004,
    val upstreamSocks5: String = "",
    val appSplitMode: String = SPLIT_ALL,
    val appSplitPackages: List<String> = emptyList(),
) {
    val isValid: Boolean get() =
        (kind == KIND_MASTER_HTTP_RELAY && mhrMode == MHR_MODE_DIRECT) ||
            (scriptIdOf(scriptUrl) != null && authKey.isNotBlank())

    /** Enabled SNI pool in rotation order (front first). */
    val sniRotation: List<String> get() {
        val pool = (enabledSnis + customSnis).map { it.trim().lowercase() }
            .filter { it.isNotEmpty() }.distinct()
        return if (pool.isEmpty()) listOf(frontDomain) else pool
    }

    val label: String get() = if (kind == KIND_MASTER_HTTP_RELAY) "MasterHttpRelay" else "Zyrln"

    /** Canonical exec URL, or "" when [scriptUrl] holds no usable id. */
    val execUrl: String get() = scriptIdOf(scriptUrl)?.let { "https://script.google.com/macros/s/$it/exec" }.orEmpty()

    fun normalized(): AppsScriptProfile = copy(
        kind = if (kind == KIND_MASTER_HTTP_RELAY) KIND_MASTER_HTTP_RELAY else KIND_ZYRLN,
        scriptUrl = execUrl.ifBlank { scriptUrl.trim() },
        authKey = authKey.trim(),
        frontDomain = frontDomain.trim().lowercase().ifBlank { DEFAULT_FRONT },
        mode = when (mode) {
            MODE_TUNNEL, MODE_FETCH -> mode
            else -> MODE_AUTO
        },
        mhrMode = when (mhrMode) {
            MHR_MODE_DIRECT, MHR_MODE_FULL_TUNNEL -> mhrMode
            else -> MHR_MODE_MITM
        },
        googleIp = googleIp.trim().takeIf { IPV4.matches(it) } ?: DEFAULT_GOOGLE_IP,
        enabledSnis = enabledSnis.map { it.trim().lowercase() }.filter { HOSTNAME.matches(it) }.distinct(),
        customSnis = customSnis.map { it.trim().lowercase() }.filter { HOSTNAME.matches(it) }.distinct(),
        logLevel = logLevel.lowercase().takeIf { it in LOG_LEVELS } ?: "info",
        parallelRelay = parallelRelay.coerceIn(1, 4),
        coalesceStepMs = coalesceStepMs.coerceIn(0, 100),
        coalesceMaxMs = coalesceMaxMs.coerceIn(0, 5000),
        upstreamSocks5 = upstreamSocks5.trim().takeIf { it.isNotEmpty() && it != "0" && SOCKS5.matches(it) } ?: "",
        appSplitMode = when (appSplitMode) {
            SPLIT_ONLY, SPLIT_EXCEPT -> appSplitMode
            else -> SPLIT_ALL
        },
        appSplitPackages = appSplitPackages.map { it.trim() }.filter { it.isNotEmpty() }.distinct(),
    )

    /** Zyrln's shareable config shape: {"url": "...", "key": "..."}. */
    fun toImportJson(): String = Json.encodeToString(
        JsonObject.serializer(),
        JsonObject(
            mapOf(
                "url" to kotlinx.serialization.json.JsonPrimitive(execUrl.ifBlank { scriptUrl }),
                "key" to kotlinx.serialization.json.JsonPrimitive(authKey),
            ),
        ),
    )

    companion object {
        const val KIND_ZYRLN = "zyrln"
        const val KIND_MASTER_HTTP_RELAY = "master_http_relay"

        const val MODE_AUTO = "auto"
        const val MODE_TUNNEL = "tunnel"
        const val MODE_FETCH = "fetch"

        const val DEFAULT_FRONT = "www.google.com"
        const val DEFAULT_MHR_FRONT = "ww.google.com"
        const val DEFAULT_GOOGLE_IP = "216.239.38.120"

        const val MHR_MODE_MITM = "apps_script_mitm"
        const val MHR_MODE_DIRECT = "direct"
        const val MHR_MODE_FULL_TUNNEL = "full_tunnel"

        const val SPLIT_ALL = "all"
        const val SPLIT_ONLY = "only_selected"
        const val SPLIT_EXCEPT = "all_except_selected"

        val LOG_LEVELS = setOf("debug", "info", "warn", "error")
        val DEFAULT_SNI_POOL = listOf(
            "ww.google.com", "www.google.com", "mail.google.com", "drive.google.com",
            "docs.google.com", "calendar.google.com", "accounts.google.com",
            "scholar.google.com", "maps.google.com", "chat.google.com",
            "translate.google.com", "play.google.com", "lens.google.com",
            "chromewebstore.google.com",
        )
        private val IPV4 = Regex("""(\d{1,3}\.){3}\d{1,3}""")
        private val HOSTNAME = Regex("""[a-z0-9.-]+\.[a-z]{2,}""")
        private val SOCKS5 = Regex("""[A-Za-z0-9._-]+:\d{1,5}""")

        private val DEPLOYMENT_ID = Regex("[A-Za-z0-9_-]{20,}")

        /**
         * The deployment id inside a full exec URL, a /macros/s/<id>/dev
         * URL, or a bare id pasted on its own; null when none is there.
         */
        fun scriptIdOf(raw: String): String? {
            val text = raw.trim().trim('"', '\'')
            if (text.isEmpty()) return null
            val marker = "/macros/s/"
            val at = text.indexOf(marker)
            if (at >= 0) {
                val id = text.substring(at + marker.length).takeWhile { it.isLetterOrDigit() || it == '-' || it == '_' }
                return id.takeIf { DEPLOYMENT_ID.matches(it) }
            }
            return text.takeIf { DEPLOYMENT_ID.matches(it) }
        }

        /**
         * A pasted Zyrln/MasterHttpRelay config: {"url": ..., "key": ...}
         * (aliases scriptUrl/authKey/deploymentId accepted). Null when
         * the text is not that shape, so generic JSON import can proceed.
         */
        fun parseImportJson(text: String): AppsScriptProfile? {
            val trimmed = text.trim()
            if (!trimmed.startsWith("{")) return null
            val obj = runCatching { Json.parseToJsonElement(trimmed).jsonObject }.getOrNull() ?: return null
            fun field(vararg names: String): String? = names.firstNotNullOfOrNull { name ->
                obj[name]?.let { runCatching { it.jsonPrimitive.contentOrNull }.getOrNull() }
                    ?.trim()?.takeIf { it.isNotEmpty() }
            }
            val url = field("url", "scriptUrl", "script_url", "deploymentId", "deployment_id", "id")
                ?: return null
            val key = field("key", "authKey", "auth_key", "auth", "password") ?: return null
            if (scriptIdOf(url) == null) return null
            val kind = field("kind", "type")?.lowercase()
            return AppsScriptProfile(
                kind = if (kind != null && "master" in kind) KIND_MASTER_HTTP_RELAY else KIND_ZYRLN,
                scriptUrl = url,
                authKey = key,
                frontDomain = field("front", "frontDomain", "front_domain", "frontDomain") ?: DEFAULT_FRONT,
                mode = field("mode") ?: MODE_AUTO,
                googleIp = field("google_ip", "googleIp") ?: DEFAULT_GOOGLE_IP,
                upstreamSocks5 = field("upstream_socks5", "upstreamSocks5") ?: "",
            ).normalized()
        }
    }
}

/**
 * One in-app Apps Script / MasterHttpRelay deployment test: the
 * exact HTTP status the fronted exec round trip ended on (null
 * when no HTTP response ever arrived), the relay fetch status
 * `s` when the script answered JSON, and a human message. The
 * sheet shows these verbatim — never a vague ok/fail.
 */
data class AppsScriptTestResult(
    val ok: Boolean,
    val httpStatus: Int? = null,
    val relayStatus: Int? = null,
    val message: String = "",
) {
    val isForbidden: Boolean get() = httpStatus == 403 || relayStatus == 403
}

/** Persian fix-it guidance shown on an exact HTTP 403 from the
 *  deployment: the three settings that actually cause it. */
const val MHR_403_GUIDANCE_FA: String =
    "راهنما: دسترسی دیپلوی (Who has access) را روی Anyone بگذار، " +
        "Execute as را روی Me بگذار و Deployment ID/URL را دوباره چک کن؛ " +
        "بعد از هر تغییر، نسخهٔ جدید (New version) منتشر کن."

/**
 * patterniha MITM-DomainFronting (GPL): a subscription of raw Xray
 * JSON profiles (fragA / fragB / oob) whose MITM inbound signs with
 * the user's own CA in mycert.crt / mycert.key (asset files next to
 * the geo data). One-tap import is just this subscription; the CA is
 * generated in-app (Platform.generateMitmCa) and must also be
 * installed as an Android user CA for browsers to trust it.
 */
/**
 * The two personal CAs are deliberately separate pairs in separate
 * storage dirs, so generating/replacing one never overwrites or
 * invalidates the other:
 *  - [MITM]: mycert.crt/mycert.key in filesDir/assets — the bare
 *    names MITM-DomainFronting raw configs reference and the Xray
 *    core resolves in its asset dir.
 *  - [MHR]: mhr-ca.crt/mhr-ca.key in filesDir/mhr-ca — signs the
 *    per-host leaves the Apps Script fetch relay (MasterHttpRelay /
 *    Zyrln fetch) terminates TLS with. Never referenced by raw
 *    configs, never in the asset dir.
 * Each must be installed as its own Android user CA.
 */
enum class PersonalCaKind(
    val certFile: String,
    val keyFile: String,
    /** Subdir of filesDir holding the pair. */
    val dirName: String,
    val subjectLabel: String,
) {
    MITM(MitmDomainFronting.CERT_FILE, MitmDomainFronting.KEY_FILE, "assets", "MITM"),
    MHR(MasterHttpRelayCa.CERT_FILE, MasterHttpRelayCa.KEY_FILE, MasterHttpRelayCa.DIR, "MHR"),
}

/** MasterHttpRelay/fetch-relay CA file names (see [PersonalCaKind]). */
object MasterHttpRelayCa {
    const val CERT_FILE = "mhr-ca.crt"
    const val KEY_FILE = "mhr-ca.key"
    const val DIR = "mhr-ca"
}

object MitmDomainFronting {
    const val NAME = "MITM-DomainFronting"
    const val SUBSCRIPTION_URL =
        "https://raw.githubusercontent.com/patterniha/MITM-DomainFronting/main/Subscription/MITM-DomainFronting.json"
    const val CERT_FILE = "mycert.crt"
    const val KEY_FILE = "mycert.key"
    // Previous (v17-v19) names, migration source only: MitmCa copies
    // an existing pair under these names to the canonical mycert.*
    // names (same CA, installed trust keeps working), and raw-config
    // certificateFile/keyFile values with these basenames are
    // rewritten to mycert.*. Nothing new is written under them.
    const val LEGACY_CERT_FILE = "zed-mitm-ca.crt"
    const val LEGACY_KEY_FILE = "zed-mitm-ca.key"
}

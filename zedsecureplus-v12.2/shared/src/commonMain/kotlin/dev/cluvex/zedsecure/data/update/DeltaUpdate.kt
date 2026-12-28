package dev.cluvex.zedsecure.data.update

import dev.cluvex.zedsecure.platform.AppInfo
import dev.cluvex.zedsecure.platform.httpJson
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Delta-update channel for the merged-core builds.
 *
 * The rolling GitHub release `merged-core-v1` in vibecoder-ir/ZedSecurePlus
 * carries, next to the full APK, a `delta-manifest.json` asset and one
 * `delta-<fromSha8>-<toSha8>.patch` per supported previous build
 * (tools/delta/make_delta.py).  The app downloads the few-MB patch,
 * reconstructs the new APK from the installed one, verifies SHA-256 +
 * signing certificate, and hands it to PackageInstaller — instead of
 * re-downloading the whole ~160 MB APK.
 */
object DeltaChannel {
    const val REPO = "vibecoder-ir/ZedSecurePlus"
    const val TAG = "merged-core-v1"
    const val MANIFEST_ASSET = "delta-manifest.json"
    const val RELEASE_API = "https://api.github.com/repos/$REPO/releases/tags/$TAG"
    const val RELEASE_PAGE = "https://github.com/$REPO/releases/tag/$TAG"
}

data class DeltaAsset(
    val fromSha256: String,
    val fromVersionCode: Long,
    val name: String,
    val size: Long,
    val sha256: String,
    val url: String,
)

data class DeltaManifest(
    val versionCode: Long,
    val versionName: String,
    val apkName: String,
    val apkSize: Long,
    val apkSha256: String,
    val apkUrl: String,
    val deltas: List<DeltaAsset>,
) {
    fun deltaFor(installedSha256: String?): DeltaAsset? =
        installedSha256?.let { sha -> deltas.firstOrNull { it.fromSha256.equals(sha, ignoreCase = true) } }
}

/** What the update dialog needs; [delta] null means full-APK fallback. */
data class DeltaUpdateInfo(
    val versionName: String,
    val versionCode: Long,
    val apkUrl: String,
    val apkSha256: String,
    val apkSize: Long,
    val delta: DeltaAsset?,
)

object DeltaUpdateChecker {
    private val json = Json { ignoreUnknownKeys = true; isLenient = true }

    /**
     * Fetch and parse delta-manifest.json from the merged-core release.
     * Null when the release/manifest does not exist yet or is unreachable,
     * so callers can fall back to the classic update check.
     */
    suspend fun fetchManifest(socksPort: Int?): DeltaManifest? = runCatching {
        val release = httpJson(
            method = "GET",
            url = DeltaChannel.RELEASE_API,
            headers = mapOf(
                "Accept" to "application/vnd.github+json",
                "User-Agent" to AppInfo.userAgent,
                "X-GitHub-Api-Version" to "2022-11-28",
            ),
            body = null,
            connectTimeoutMs = 12_000,
            readTimeoutMs = 15_000,
            socksPort = socksPort,
        )
        if (release.code !in 200..299) return@runCatching null
        val manifestUrl = assetUrl(release.body, DeltaChannel.MANIFEST_ASSET)
            ?: return@runCatching null
        val manifest = httpJson(
            method = "GET",
            url = manifestUrl,
            headers = mapOf("User-Agent" to AppInfo.userAgent),
            body = null,
            connectTimeoutMs = 12_000,
            readTimeoutMs = 15_000,
            socksPort = socksPort,
        )
        if (manifest.code !in 200..299) return@runCatching null
        parseManifest(manifest.body)
    }.getOrNull()

    fun assetUrl(releaseJson: String, assetName: String): String? {
        val root = json.parseToJsonElement(releaseJson) as? JsonObject ?: return null
        val assets = root["assets"] as? JsonArray ?: return null
        for (element in assets) {
            val asset = element as? JsonObject ?: continue
            if (asset.text("name") == assetName) return asset.text("browser_download_url")
        }
        return null
    }

    fun parseManifest(body: String): DeltaManifest? {
        val root = json.parseToJsonElement(body) as? JsonObject ?: return null
        val apk = root["apk"] as? JsonObject ?: return null
        val deltas = (root["deltas"] as? JsonArray).orEmpty().mapNotNull { element ->
            val d = element as? JsonObject ?: return@mapNotNull null
            DeltaAsset(
                fromSha256 = d.text("fromSha256") ?: return@mapNotNull null,
                fromVersionCode = d.long("fromVersionCode") ?: 0L,
                name = d.text("name") ?: return@mapNotNull null,
                size = d.long("size") ?: 0L,
                sha256 = d.text("sha256") ?: return@mapNotNull null,
                url = d.text("url") ?: return@mapNotNull null,
            )
        }
        return DeltaManifest(
            versionCode = root.long("versionCode") ?: return null,
            versionName = root.text("versionName").orEmpty(),
            apkName = apk.text("name").orEmpty(),
            apkSize = apk.long("size") ?: 0L,
            apkSha256 = apk.text("sha256") ?: return null,
            apkUrl = apk.text("url") ?: return null,
            deltas = deltas,
        )
    }

    private fun JsonObject.text(key: String): String? =
        (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.content

    private fun JsonObject.long(key: String): Long? =
        (this[key] as? JsonPrimitive)?.content?.toLongOrNull()
}

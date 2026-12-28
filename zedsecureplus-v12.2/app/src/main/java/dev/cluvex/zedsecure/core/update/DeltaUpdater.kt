package dev.cluvex.zedsecure.core.update

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import dev.cluvex.zedsecure.data.update.DeltaUpdateInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * Downloads a delta patch (or the full APK as fallback), rebuilds the new
 * APK from the installed one, verifies it, and launches installation.
 *
 * Verification, all before anything is handed to the installer:
 *  1. download URL (and every redirect) is https on a GitHub host,
 *     streamed under a hard size cap, into an app-generated filename
 *     inside the updates cache dir (manifest names never become paths),
 *  2. patch SHA-256 == manifest, and the patch header's new-APK SHA-256
 *     + target versionCode == manifest,
 *  3. reconstructed APK SHA-256 == manifest (inside [DeltaPatch.apply]),
 *  4. archive package name == this package, versionCode > installed,
 *  5. archive signing certificate(s) == installed signing certificate(s).
 * Any failure deletes the files and returns Result.failure; the UI then
 * offers the release page.
 */
object DeltaUpdater {

    /** Hosts the real flow uses: manifest URLs are github.com release
     *  download links, which redirect to the asset CDNs. */
    private val ALLOWED_HOSTS = setOf(
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    )

    /** Absolute streaming cap when the manifest carries no size. The
     *  full APK is ~160 MB; a delta patch is a few MB. */
    internal const val MAX_DOWNLOAD_BYTES = 512L * 1024 * 1024

    /** Pure: https + GitHub-host allowlist, no userinfo, default port. */
    internal fun isAllowedUpdateUrl(url: String): Boolean {
        val parsed = runCatching { URL(url) }.getOrNull() ?: return false
        return parsed.protocol.equals("https", ignoreCase = true) &&
            (parsed.host ?: "").lowercase() in ALLOWED_HOSTS &&
            parsed.userInfo == null &&
            (parsed.port == -1 || parsed.port == 443)
    }

    /** Pure: streaming cap for a download. A manifest size is the cap
     *  itself, so an oversized body aborts mid-stream instead of after. */
    internal fun downloadCap(expectedSize: Long): Long =
        if (expectedSize > 0) minOf(expectedSize, MAX_DOWNLOAD_BYTES) else MAX_DOWNLOAD_BYTES

    /** Pure: the patch header must pin the exact APK the manifest
     *  promises, not just any newer build. */
    internal fun headerMatchesManifest(header: DeltaPatch.Header, info: DeltaUpdateInfo): Boolean =
        header.newSha256.equals(info.apkSha256, ignoreCase = true) &&
            header.toVersionCode == info.versionCode

    /**
     * Pure: resolve [name] inside [dir], refusing anything whose
     * canonical path escapes [dir] (traversal, absolute paths, or a
     * pre-planted symlink). Only app-generated fixed names are used,
     * so this is defence in depth, but it is checked before every
     * write and delete.
     */
    internal fun containedFile(dir: File, name: String): File {
        val file = File(dir, name)
        val parent = file.canonicalFile.parentFile
        require(parent != null && parent == dir.canonicalFile) {
            "update file escapes its directory: $name"
        }
        return file
    }

    /** Delete only if the canonical path is still inside [dir]; never
     *  follow a swapped-in link to delete something outside. */
    private fun deleteContained(dir: File, file: File) {
        if (runCatching { containedFile(dir, file.name).canonicalFile == file.canonicalFile }
                .getOrDefault(false)
        ) {
            file.delete()
        }
    }

    /** A contained file ready to be written: a stale symlink at the
     *  fixed name is unlinked first so the download cannot be
     *  redirected through it. */
    private fun prepareContainedFile(dir: File, name: String): File {
        val raw = File(dir, name)
        // The download truncates anyway; unlinking first also drops a
        // stale symlink instead of writing through it. File.delete on
        // a symlink removes the link itself, never its target.
        if (raw.exists()) raw.delete()
        return containedFile(dir, name)
    }

    fun installedVersionCode(context: Context): Long = runCatching {
        val info = context.packageManager.getPackageInfo(context.packageName, 0)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) info.longVersionCode
        else @Suppress("DEPRECATION") info.versionCode.toLong()
    }.getOrDefault(0L)

    suspend fun installedApkSha256(context: Context): String? = withContext(Dispatchers.IO) {
        runCatching {
            DeltaPatch.sha256Hex(File(context.applicationInfo.sourceDir))
        }.getOrNull()
    }

    suspend fun install(
        context: Context,
        info: DeltaUpdateInfo,
        progress: (Float) -> Unit,
    ): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val dir = File(context.cacheDir, "updates").apply { mkdirs() }
            val apkFile = prepareContainedFile(dir, "update-${info.versionCode}.apk")
            val delta = info.delta
            if (delta != null) {
                // App-generated fixed name: delta.name comes from the
                // manifest and must never become a filesystem path
                // (a crafted "../../shared_prefs/…" would otherwise be
                // overwritten by the download and deleted in finally).
                val patchFile = prepareContainedFile(dir, "update-${info.versionCode}.patch")
                try {
                    download(delta.url, patchFile, delta.size) { done ->
                        progress(done * 0.7f)
                    }
                    check(DeltaPatch.sha256Hex(patchFile).equals(delta.sha256, ignoreCase = true)) {
                        "delta patch SHA-256 mismatch"
                    }
                    check(headerMatchesManifest(DeltaPatch.readHeader(patchFile), info)) {
                        "delta patch header does not match the manifest APK"
                    }
                    progress(0.72f)
                    DeltaPatch.apply(
                        oldApk = File(context.applicationInfo.sourceDir),
                        patch = patchFile,
                        out = apkFile,
                    ) { done -> progress(0.72f + done * 0.23f) }
                } finally {
                    deleteContained(dir, patchFile)
                }
            } else {
                download(info.apkUrl, apkFile, info.apkSize) { done ->
                    progress(done * 0.95f)
                }
                check(DeltaPatch.sha256Hex(apkFile).equals(info.apkSha256, ignoreCase = true)) {
                    "APK SHA-256 mismatch"
                }
            }
            progress(0.97f)
            try {
                verifyArchive(context, apkFile, info)
            } catch (t: Throwable) {
                deleteContained(dir, apkFile)
                throw t
            }
            launchInstall(context, apkFile)
            progress(1f)
        }
    }

    private fun download(url: String, out: File, expectedSize: Long, progress: (Float) -> Unit) {
        val cap = downloadCap(expectedSize)
        var current = url
        try {
            repeat(6) {
                // Checked on the initial URL and on every redirect hop:
                // a manifest (or a compromised redirect) must not be
                // able to point the updater at an arbitrary host.
                check(isAllowedUpdateUrl(current)) { "update URL is not an allowed GitHub https URL" }
                val conn = (URL(current).openConnection() as HttpURLConnection).apply {
                    connectTimeout = 15_000
                    readTimeout = 60_000
                    instanceFollowRedirects = false
                    setRequestProperty("User-Agent", "ZedSecurePlus-delta-updater")
                }
                try {
                    when (conn.responseCode) {
                        in 300..399 -> {
                            val location = conn.getHeaderField("Location")
                                ?: error("redirect without Location")
                            // Resolve relative Locations; the loop head
                            // re-validates the result before connecting.
                            current = URL(URL(current), location).toString()
                            return@repeat
                        }
                        HttpURLConnection.HTTP_OK -> {
                            check(conn.contentLengthLong <= cap) {
                                "update download exceeds size cap"
                            }
                            val total = if (expectedSize > 0) expectedSize else conn.contentLengthLong
                            conn.inputStream.use { input ->
                                FileOutputStream(out).use { sink ->
                                    val buf = ByteArray(64 * 1024)
                                    var done = 0L
                                    while (true) {
                                        val n = input.read(buf)
                                        if (n < 0) break
                                        done += n
                                        // Abort mid-stream, before the
                                        // oversized bytes reach disk.
                                        check(done <= cap) {
                                            "update download exceeds size cap"
                                        }
                                        sink.write(buf, 0, n)
                                        if (total > 0) {
                                            progress((done.toFloat() / total).coerceIn(0f, 1f))
                                        }
                                    }
                                }
                            }
                            if (expectedSize > 0 && out.length() != expectedSize) {
                                error("download size mismatch: ${out.length()} != $expectedSize")
                            }
                            return
                        }
                        else -> error("HTTP ${conn.responseCode} downloading update")
                    }
                } finally {
                    conn.disconnect()
                }
            }
            error("too many redirects downloading update")
        } catch (t: Throwable) {
            // Never leave a partial/oversized file behind. `out` is an
            // app-generated name inside the updates dir (see
            // prepareContainedFile), so this delete cannot escape it.
            out.delete()
            throw t
        }
    }

    @Suppress("DEPRECATION")
    private fun verifyArchive(context: Context, apkFile: File, info: DeltaUpdateInfo) {
        val pm = context.packageManager
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            PackageManager.GET_SIGNATURES
        }
        val archive = pm.getPackageArchiveInfo(apkFile.absolutePath, flags)
            ?: error("downloaded file is not a valid APK")
        check(archive.packageName == context.packageName) {
            "package mismatch: ${archive.packageName}"
        }
        val archiveVersion = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            archive.longVersionCode
        } else {
            archive.versionCode.toLong()
        }
        check(archiveVersion > installedVersionCode(context)) {
            "archive versionCode $archiveVersion is not newer than installed"
        }
        check(archiveVersion == info.versionCode) {
            "archive versionCode $archiveVersion != manifest ${info.versionCode}"
        }
        val installed = pm.getPackageInfo(context.packageName, flags)
        check(certDigests(archive) == certDigests(installed)) {
            "signing certificate does not match the installed app"
        }
    }

    @Suppress("DEPRECATION")
    private fun certDigests(info: PackageInfo): Set<String> {
        val certs: List<ByteArray> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val signing = info.signingInfo ?: return emptySet()
            val signers = if (signing.hasMultipleSigners()) {
                signing.apkContentsSigners
            } else {
                signing.signingCertificateHistory
            }
            signers?.map { it.toByteArray() } ?: emptyList()
        } else {
            info.signatures?.map { it.toByteArray() } ?: emptyList()
        }
        return certs.map { cert ->
            MessageDigest.getInstance("SHA-256").digest(cert)
                .joinToString("") { "%02x".format(it) }
        }.toSet()
    }

    private fun launchInstall(context: Context, apkFile: File) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            !context.packageManager.canRequestPackageInstalls()
        ) {
            // No install permission yet: send the user to the system
            // toggle; the verified APK stays in cache for the next tap.
            context.startActivity(
                Intent(
                    Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:${context.packageName}"),
                ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            )
            error("install permission not granted yet")
        }
        val installer = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(
            PackageInstaller.SessionParams.MODE_FULL_INSTALL,
        ).apply {
            setAppPackageName(context.packageName)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_REQUIRED)
            }
        }
        val sessionId = installer.createSession(params)
        try {
            installer.openSession(sessionId).use { session ->
                session.openWrite("update.apk", 0, apkFile.length()).use { sink ->
                    apkFile.inputStream().use { it.copyTo(sink, 64 * 1024) }
                    session.fsync(sink)
                }
                val statusIntent = Intent(context, DeltaInstallReceiver::class.java)
                    .setAction(DeltaInstallReceiver.ACTION_STATUS)
                val pending = PendingIntent.getBroadcast(
                    context,
                    sessionId,
                    statusIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                )
                session.commit(pending.intentSender)
            }
        } catch (t: Throwable) {
            runCatching { installer.abandonSession(sessionId) }
            // Fallback: classic install intent via FileProvider.
            val uri = FileProvider.getUriForFile(
                context,
                "${context.packageName}.fileprovider",
                apkFile,
            )
            context.startActivity(
                Intent(Intent.ACTION_VIEW).apply {
                    setDataAndType(uri, "application/vnd.android.package-archive")
                    addFlags(
                        Intent.FLAG_ACTIVITY_NEW_TASK or
                            Intent.FLAG_GRANT_READ_URI_PERMISSION,
                    )
                },
            )
        }
    }
}

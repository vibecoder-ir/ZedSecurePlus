package dev.cluvex.zedsecure.ui.platform

import androidx.compose.runtime.staticCompositionLocalOf
import dev.cluvex.zedsecure.data.assets.GeoAssets
import dev.cluvex.zedsecure.data.update.Distribution
import dev.cluvex.zedsecure.data.update.GitHubReleases

data class LiveStats(

    val cpuPercent: Float? = null,

    val coreCount: Int = 1,

    val memoryBytes: Long? = null,

    val threads: Int? = null,

    val tempC: Float? = null,

    val thermalHeadroom: Float? = null,

    val batteryPercent: Int? = null,
    val charging: Boolean = false,

    val currentMilliAmps: Int? = null,

    val thermalStatus: Int? = null,

    val processUptimeMs: Long? = null,
)

interface Platform {
    fun copyToClipboard(text: String)
    fun readClipboard(): String?
    fun shareText(text: String)
    fun openUri(url: String)

    fun toast(message: String)

    fun shareFiles(files: List<Pair<String, ByteArray>>) {}

    fun saveFile(name: String, mime: String, bytes: ByteArray) {}

    /**
     * Personal CAs, one pair per [PersonalCaKind] in separate storage
     * dirs: MITM = mycert.crt/mycert.key (asset dir, raw-config
     * reference), MHR = mhr-ca.crt/mhr-ca.key (fetch relay leaves).
     * Generating/replacing one never touches the other. Platforms
     * without that storage report [MitmCaInfo.supported] = false.
     */
    fun caInfo(kind: dev.cluvex.zedsecure.domain.config.PersonalCaKind): MitmCaInfo =
        MitmCaInfo(supported = false, present = false, kind = kind)

    /** Generates that kind's CA when absent; [force] replaces its pair only. */
    fun generateCa(kind: dev.cluvex.zedsecure.domain.config.PersonalCaKind, force: Boolean): MitmCaInfo =
        caInfo(kind)

    /** That kind's cert PEM bytes for share/export (never the private key). */
    fun caCertPem(kind: dev.cluvex.zedsecure.domain.config.PersonalCaKind): ByteArray? = null

    /**
     * Generate that kind's CA if absent and open the Android CA
     * installer with its cert bytes + file name (one tap).
     */
    fun installCaCertificate(kind: dev.cluvex.zedsecure.domain.config.PersonalCaKind): Boolean = false

    /**
     * Save that kind's cert to the phone Downloads (MediaStore on
     * Android 10+, app-external fallback below / on failure) under
     * exactly its in-app file name. Returns a location label such as
     * "Downloads/mhr-ca.crt", or null on failure.
     */
    fun saveCaCertToDownloads(kind: dev.cluvex.zedsecure.domain.config.PersonalCaKind): String? = null

    /**
     * Import a .crt/.key file as that kind's pair, auto-saved under
     * its canonical names (no save picker). Returns canonical name.
     */
    fun importCaFile(
        kind: dev.cluvex.zedsecure.domain.config.PersonalCaKind,
        name: String,
        bytes: ByteArray,
    ): String? = null

    // MITM-kind delegates kept for existing call sites.
    fun mitmCaInfo(): MitmCaInfo = caInfo(dev.cluvex.zedsecure.domain.config.PersonalCaKind.MITM)

    fun generateMitmCa(force: Boolean): MitmCaInfo =
        generateCa(dev.cluvex.zedsecure.domain.config.PersonalCaKind.MITM, force)

    fun mitmCaCertPem(): ByteArray? = caCertPem(dev.cluvex.zedsecure.domain.config.PersonalCaKind.MITM)

    fun installMitmCertificate(): Boolean =
        installCaCertificate(dev.cluvex.zedsecure.domain.config.PersonalCaKind.MITM)

    fun importMitmCaFile(name: String, bytes: ByteArray): String? =
        importCaFile(dev.cluvex.zedsecure.domain.config.PersonalCaKind.MITM, name, bytes)

    /** Resolve host to an IPv4 (mhrv-rs Auto-detect google_ip); blocking. */
    fun resolveIpv4(host: String): String? = null

    /** TLS handshake to googleIp:443 with SNI; ms or -1. Blocking. */
    fun testSni(googleIp: String, sni: String): Long = -1

    /**
     * In-app Apps Script / MasterHttpRelay deployment test: one
     * real fronted round trip (MHR: small example.com fetch),
     * reporting the exact HTTP status. Blocking; IO thread only.
     */
    fun testAppsScript(
        profile: dev.cluvex.zedsecure.domain.config.AppsScriptProfile,
    ): dev.cluvex.zedsecure.domain.config.AppsScriptTestResult =
        dev.cluvex.zedsecure.domain.config.AppsScriptTestResult(
            ok = false, message = "تست دیپلوی روی این پلتفرم پشتیبانی نمی‌شود.",
        )

    fun liveStats(): LiveStats = LiveStats()

    val isComputer: Boolean get() = false

    fun cryptoAcceleration(): String = ""

    fun installedApps(): List<InstalledApp> = emptyList()

    fun appIcon(packageName: String): ByteArray? = null

    fun scanQrCode(onResult: (String?) -> Unit) { onResult(null) }

    fun scanQrFromImage(onResult: (String?) -> Unit) { onResult(null) }

    val supportsQrScan: Boolean get() = false

    val supportsSystemProxy: Boolean get() = false

    val supportsSniSpoof: Boolean get() = true

    val supportsTun: Boolean get() = true

    val choosesTunEngine: Boolean get() = true

    val isMac: Boolean get() = false

    val supportsNetworkTypeRules: Boolean get() = false

    val automaticRendering: AutomaticRendering? get() = null

    fun lanIpv4Addresses(): List<String> = emptyList()

    val supportsPerAppProxy: Boolean get() = false

    /** Net-merge (Wi-Fi + cellular balancing) needs Android
     *  requestNetwork/bindSocket; other platforms hide the card. */
    val supportsNetMerge: Boolean get() = false

    val adminAccess: AdminAccess? get() = null

    val supportsDynamicColor: Boolean get() = false

    val hasStatusNotification: Boolean get() = false

    val simCountry: String? get() = null

    val mobileNetworkCountry: String? get() = null

    val geoAssets: GeoAssets? get() = null

    suspend fun pickFileBytes(): FilePick? = null

    val droppedFiles: kotlinx.coroutines.flow.StateFlow<List<FilePick>> get() = noDrops

    fun takeDroppedFiles(): List<FilePick> = emptyList()

    suspend fun pickProgram(): String? = null

    val dnsScanner: dev.cluvex.zedsecure.scan.ScanBackend? get() = null

    val rootScanner: dev.cluvex.zedsecure.scan.ScanBackend? get() = null

    fun hasRoot(): Boolean = false

    val tunnelTester: dev.cluvex.zedsecure.scan.TunnelTester? get() = null

    val aetherTools: dev.cluvex.zedsecure.core.AetherTools? get() = null

    fun systemDnsServers(): List<String> = emptyList()

    fun otherVpnActive(): Boolean = false

    val networkLabel: String? get() = null

    val geoipFile: String? get() = null

    val isIgnoringBatteryOptimizations: Boolean get() = true

    val supportsBatteryOptimization: Boolean get() = false

    fun openBatteryOptimizationSettings() {}

    val distribution: Distribution get() = Distribution.GitHub

    val deviceAbis: List<String> get() = emptyList()

    fun canInstallUpdate(info: dev.cluvex.zedsecure.data.update.UpdateInfo): Boolean = false

    suspend fun installUpdate(info: dev.cluvex.zedsecure.data.update.UpdateInfo, progress: (Float) -> Unit): Result<Unit> =
        Result.failure(UnsupportedOperationException("updates install from the store on this platform"))

    /** Delta updates (merged-core channel): Android only for now. */
    val supportsDeltaUpdate: Boolean get() = false

    val installedVersionCode: Long get() = 0L

    /** SHA-256 of the installed APK file, to pick a matching delta. */
    suspend fun installedApkSha256(): String? = null

    /**
     * Download the delta (or full APK when info.delta is null), rebuild,
     * verify SHA-256 + signing certificate, launch the installer.
     * progress: 0f..1f across download/apply/verify.
     */
    suspend fun installDeltaUpdate(
        info: dev.cluvex.zedsecure.data.update.DeltaUpdateInfo,
        progress: (Float) -> Unit,
    ): Result<Unit> =
        Result.failure(UnsupportedOperationException("delta updates are not supported on this platform"))

    fun openStorePage() {
        openUri(
            if (distribution == Distribution.PlayStore) dev.cluvex.zedsecure.data.update.PlayStore.WEB_URL
            else GitHubReleases.PROJECT_URL,
        )
    }
}

enum class AutomaticRendering { Gpu, SoftwareWindows, SoftwareNvidiaWayland }

interface AdminAccess {
    val remembered: Boolean

    fun setRemembered(on: Boolean): Result<Unit>
}

data class FilePick(val name: String, val bytes: ByteArray)

private val noDrops = kotlinx.coroutines.flow.MutableStateFlow<List<FilePick>>(emptyList())

data class InstalledApp(
    val packageName: String,
    val label: String,
    val isSystem: Boolean,
    val iconPng: ByteArray? = null,
)

val LocalPlatform = staticCompositionLocalOf<Platform> {
    error("LocalPlatform not provided — wrap the UI in a Platform provider")
}

data class MitmCaInfo(
    val supported: Boolean,
    val present: Boolean,
    val subject: String = "",
    val notAfterMs: Long = 0,
    val fingerprintSha256: String = "",
    val kind: dev.cluvex.zedsecure.domain.config.PersonalCaKind =
        dev.cluvex.zedsecure.domain.config.PersonalCaKind.MITM,
    /**
     * Best-effort Android user-CA-store presence by fingerprint:
     * true = this exact cert is installed, false = store readable
     * and it is not there, null = no cert yet / store unreadable.
     */
    val installed: Boolean? = null,
) {
    val certFile: String get() = kind.certFile
    val keyFile: String get() = kind.keyFile

    /** "AA:BB:CC:…:YY:ZZ" short form of [fingerprintSha256]. */
    val fingerprintShort: String
        get() {
            val parts = fingerprintSha256.split(":").filter { it.isNotEmpty() }
            return if (parts.size <= 5) fingerprintSha256
            else (parts.take(3) + "…" + parts.takeLast(2)).joinToString(":")
        }
}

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
     * Personal MITM CA (zed-mitm-ca.crt/zed-mitm-ca.key) for MITM-DomainFronting
     * and the Apps Script fetch relay. Platforms without an asset dir
     * the core reads report [MitmCaInfo.supported] = false.
     */
    fun mitmCaInfo(): MitmCaInfo = MitmCaInfo(supported = false, present = false)

    /** Generates the CA when absent; [force] replaces an existing pair. */
    fun generateMitmCa(force: Boolean): MitmCaInfo = mitmCaInfo()

    /** zed-mitm-ca.crt PEM bytes for share/export (never the private key). */
    fun mitmCaCertPem(): ByteArray? = null

    /** Generate CA if absent and open the Android CA installer (one tap). */
    fun installMitmCertificate(): Boolean = false

    /**
     * Import a .crt/.key file into the asset dir, auto-saved as
     * zed-mitm-ca.crt/.key (no save picker). Returns canonical name.
     */
    fun importMitmCaFile(name: String, bytes: ByteArray): String? = null

    /** Resolve host to an IPv4 (mhrv-rs Auto-detect google_ip); blocking. */
    fun resolveIpv4(host: String): String? = null

    /** TLS handshake to googleIp:443 with SNI; ms or -1. Blocking. */
    fun testSni(googleIp: String, sni: String): Long = -1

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
)

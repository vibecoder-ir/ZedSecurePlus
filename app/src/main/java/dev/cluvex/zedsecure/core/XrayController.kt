package dev.cluvex.zedsecure.core

import android.content.Context
import android.os.Build
import dev.cluvex.zedsecure.core.AppLog as Log
import dev.cluvex.zedsecure.domain.config.MitmDomainFronting
import dev.cluvex.zedsecure.domain.config.PersonalCaKind
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.Libv2ray
import java.io.File

object XrayController {
    private const val TAG = "XrayController"

    private var controller: CoreController? = null

    @Volatile
    private var initialized = false

    @Volatile
    private var appContext: Context? = null

    var onCoreShutdown: (() -> Unit)? = null

    @Volatile
    private var stoppingOnPurpose = false

    @Volatile
    var lastError: String? = null
        private set

    /**
     * The bundled Xray core is arm64-only. On x86_64 devices (emulators,
     * Chromebooks) it runs under ARM translation, where its Go runtime
     * reads a system register the translator does not implement and the
     * whole process dies with SIGILL; runCatching cannot catch that.
     * Refuse to touch the core there instead of crashing at startup.
     */
    val coreSupported: Boolean
        get() = Build.SUPPORTED_ABIS.firstOrNull()?.startsWith("arm") == true

    fun runtimeReport(limit: Int = 12): String =
        if (!coreSupported) "unavailable: x86_64 translation"
        else runCatching { Libv2ray.runtimeReport(limit.toLong()) }.getOrElse { "unavailable: ${it.message}" }

    fun cryptoAcceleration(): String =
        if (!coreSupported) ""
        else runCatching { Libv2ray.cryptoAcceleration() }.getOrElse { "" }

    @Synchronized
    fun init(context: Context) {
        if (initialized) return
        if (!coreSupported) {
            lastError = "Xray core is arm64-only and cannot run under x86_64 translation"
            Log.e(TAG, lastError!!)
            return
        }

        CoreCrashLog.install(context)
        val assets = File(context.filesDir, "assets").apply { mkdirs() }.absolutePath
        Libv2ray.initCoreEnv(assets, "")
        controller = Libv2ray.newCoreController(object : CoreCallbackHandler {
            override fun onEmitStatus(status: Long, message: String?): Long = 0
            override fun startup(): Long = 0
            override fun shutdown(): Long {
                if (!stoppingOnPurpose) {
                    dev.cluvex.zedsecure.core.dialer.BrowserDialerManager.stop()
                    onCoreShutdown?.invoke()
                }
                return 0
            }
        })
        initialized = true
    }

    fun warmUp(context: Context) {
        appContext = context.applicationContext
        if (initialized) return
        val app = context.applicationContext
        Thread({ runCatching { init(app) } }, "zed-core-init").apply { isDaemon = true }.start()
    }

    private fun ready(): CoreController? {
        if (!initialized) appContext?.let { runCatching { init(it) } }
        return controller
    }

    val isRunning: Boolean
        get() = controller?.isRunning ?: false

    /**
     * MITM raw configs (main or per-app lane, cloned decrypt
     * inbounds included) reference mycert.crt/.key in the asset
     * dir; make sure the pair exists before any core loads it.
     * Shared by the main core and FrontCore (engine/sing-box lane
     * fronts): a MITM lane on an engine main runs in FrontCore,
     * which previously never ensured the CA. A previous-name
     * reference that reached here unrewritten still triggers
     * ensure(), which migrates the pair.
     */
    fun ensureMitmCa(context: Context?, configJson: String) {
        if (MitmDomainFronting.CERT_FILE !in configJson &&
            MitmDomainFronting.KEY_FILE !in configJson &&
            MitmDomainFronting.LEGACY_CERT_FILE !in configJson &&
            MitmDomainFronting.LEGACY_KEY_FILE !in configJson
        ) return
        (context ?: appContext)?.let { ctx ->
            val material = MitmCa.ensure(ctx, PersonalCaKind.MITM)
            Log.i(TAG, "MITM CA ensure ca=mycert.crt present=${material != null} fp=${MitmCa.state(ctx, PersonalCaKind.MITM).fingerprintSha256.take(23)}")
        }
    }

    fun start(configJson: String): Boolean {
        ensureMitmCa(appContext, configJson)
        val c = ready() ?: return false
        if (c.isRunning) stopQuietly(c)
        lastError = null
        // Browser dialer address must be in the core environment before start;
        // the dialer service connects to the core once it is running. Both are
        // guarded inside the manager so a dialer failure never breaks start.
        val dialerArmed = dev.cluvex.zedsecure.core.dialer.BrowserDialerManager.prepare()
        return try {
            c.startLoop(configJson, 0)
            val running = c.isRunning
            if (running && dialerArmed) {
                val ctx = appContext
                if (ctx != null) {
                    dev.cluvex.zedsecure.core.dialer.BrowserDialerManager.startService(ctx)
                } else {
                    Log.w(TAG, "browser dialer armed but no app context; service not started")
                }
            } else if (!running && dialerArmed) {
                dev.cluvex.zedsecure.core.dialer.BrowserDialerManager.stop()
            }
            running
        } catch (e: Exception) {
            Log.e(TAG, "startLoop failed", e)
            lastError = e.message?.takeIf { it.isNotBlank() } ?: e.toString()
            if (dialerArmed) dev.cluvex.zedsecure.core.dialer.BrowserDialerManager.stop()
            false
        }
    }

    fun stop() {
        dev.cluvex.zedsecure.core.dialer.BrowserDialerManager.stop()
        controller?.takeIf { runCatching { it.isRunning }.getOrDefault(false) }?.let { stopQuietly(it) }
    }

    @Synchronized
    private fun stopQuietly(c: CoreController) {
        stoppingOnPurpose = true
        try {
            runCatching { c.stopLoop() }.onFailure { Log.e(TAG, "stopLoop failed", it) }
        } finally {
            stoppingOnPurpose = false
        }
    }

    fun readTrafficDelta(): Pair<Long, Long> =
        trafficDeltaOf(runCatching { controller?.queryAllOutboundTrafficStats() }.getOrNull())

    fun trafficDeltaOf(stats: String?): Pair<Long, Long> {
        val byTag = HashMap<String, LongArray>()
        for (entry in stats.orEmpty().split(';')) {
            val parts = entry.split(',')
            if (parts.size != 3) continue
            val value = parts[2].toLongOrNull() ?: continue
            val slot = byTag.getOrPut(parts[0]) { LongArray(2) }
            when (parts[1]) {
                "downlink" -> slot[0] += value
                "uplink" -> slot[1] += value
            }
        }
        return TrafficTags.pick(byTag)
    }

    fun measureDelay(url: String): Long =
        runCatching { ready()?.measureDelay(url) ?: -1L }.getOrDefault(-1L)

    fun measureDelayDetailed(url: String): dev.cluvex.zedsecure.core.CoreProbe.DelayOutcome {
        val c = ready()
            ?: return dev.cluvex.zedsecure.core.CoreProbe.DelayOutcome(-1L, null)
        return try {
            dev.cluvex.zedsecure.core.CoreProbe.DelayOutcome(c.measureDelay(url), null)
        } catch (e: Exception) {
            dev.cluvex.zedsecure.core.CoreProbe.DelayOutcome(-1L, e.message)
        }
    }
}

package dev.cluvex.zedsecure.core.dialer

import android.content.Context
import dev.cluvex.zedsecure.core.AppLog as Log
import libv2ray.Libv2ray
import java.net.ServerSocket

/**
 * Lifecycle for the PattNG-style browser dialer on top of zedcore.
 *
 * The core reads the dialer address from its environment
 * (Libv2ray.reconcileBrowserDialer sets xray.browser.dialer and reloads), so
 * the address must be reconciled before the core starts; the dialer service
 * itself (OkHttp or WebView) connects to the core's control endpoint and is
 * started after the core is running. On stop the address is cleared and the
 * service is torn down. Every step is guarded: a dialer failure must never
 * break VPN start/stop, it only loses the browser-dialer fingerprint.
 */
object BrowserDialerManager {
    private const val TAG = "BrowserDialer"

    enum class Mode(val value: String) {
        OKHTTP("OkHttp"),
        WEBVIEW("WebView"),
        ;

        companion object {
            fun from(value: String?): Mode? = entries.find { it.value == value }
        }
    }

    /** Mode requested for the next core start; set from the active profile. */
    @Volatile
    var requestedMode: Mode? = null

    private var service: IDialerService? = null
    private var dialerAddr: String = ""

    /**
     * Call before core start. Picks a free loopback port and reconciles it
     * into the core environment. Returns true when a dialer is armed.
     */
    @Synchronized
    fun prepare(): Boolean {
        stopLocked(clearRequested = false)
        val mode = requestedMode ?: return false
        return runCatching {
            val port = ServerSocket(0).use { it.localPort }
            dialerAddr = "127.0.0.1:$port"
            Libv2ray.reconcileBrowserDialer(dialerAddr)
            Log.i(TAG, "browser dialer armed mode=${mode.value} addr=$dialerAddr")
            true
        }.getOrElse {
            Log.e(TAG, "browser dialer prepare failed; continuing without it", it)
            dialerAddr = ""
            false
        }
    }

    /** Call after the core is running; starts the dialer service. */
    fun startService(context: Context) {
        // Service start/stop may wait on the main thread (WebView); never
        // hold the manager lock across those calls or stop() from main
        // deadlocks behind it.
        val (mode, addr, old) = synchronized(this) {
            val m = requestedMode ?: return
            if (dialerAddr.isEmpty()) return
            Triple(m, dialerAddr, service).also { service = null }
        }
        runCatching { old?.stop() }
        val created = when (mode) {
            Mode.OKHTTP -> DialerNativeService()
            Mode.WEBVIEW -> DialerWebviewService()
        }
        runCatching {
            created.start(context.applicationContext, addr)
            synchronized(this) { service = created }
            Log.i(TAG, "browser dialer service started mode=${mode.value}")
        }.onFailure {
            Log.e(TAG, "browser dialer service start failed; VPN continues without it", it)
            runCatching { created.stop() }
        }
    }

    /** Call on core stop / service teardown. Safe to call repeatedly. */
    fun stop() {
        val old = synchronized(this) {
            val o = service
            service = null
            requestedMode = null
            o
        }
        runCatching { old?.stop() }
            .onFailure { Log.w(TAG, "browser dialer service stop failed", it) }
        val hadAddr = synchronized(this) {
            val had = dialerAddr.isNotEmpty()
            dialerAddr = ""
            had
        }
        if (hadAddr) {
            runCatching { Libv2ray.reconcileBrowserDialer("") }
                .onFailure { Log.w(TAG, "browser dialer reconcile-clear failed", it) }
        }
    }

    private fun stopLocked(clearRequested: Boolean) {
        // Only called from prepare() under the lock; service stop here is
        // bounded by the WebView 3s timeout, and stop() no longer queues
        // behind this lock for its own service call.
        runCatching { service?.stop() }
            .onFailure { Log.w(TAG, "browser dialer service stop failed", it) }
        service = null
        if (dialerAddr.isNotEmpty()) {
            dialerAddr = ""
            runCatching { Libv2ray.reconcileBrowserDialer("") }
                .onFailure { Log.w(TAG, "browser dialer reconcile-clear failed", it) }
        }
        if (clearRequested) requestedMode = null
    }
}

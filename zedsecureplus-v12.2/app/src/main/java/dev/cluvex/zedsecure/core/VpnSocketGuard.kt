package dev.cluvex.zedsecure.core

import android.net.VpnService

object VpnSocketGuard {
    @Volatile
    var service: VpnService? = null

    fun protect(fd: Int): Boolean = service?.let { runCatching { it.protect(fd) }.getOrDefault(false) } ?: true

    /** Protect an unconnected socket so its traffic bypasses the VPN tunnel. */
    fun protect(socket: java.net.Socket): Boolean =
        service?.let { runCatching { it.protect(socket) }.getOrDefault(false) } ?: true
}

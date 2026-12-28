package dev.cluvex.zedsecure.core.dialer

import dev.cluvex.zedsecure.core.AppLog as Log
import dev.cluvex.zedsecure.core.VpnSocketGuard
import java.net.InetAddress
import java.net.Socket
import javax.net.SocketFactory

/**
 * Sockets for the browser dialer's own upstream connections.
 *
 * PattNG relies on excluding its own package from the VPN
 * (addDisallowedApplication(self)) so dialer traffic never enters the tunnel.
 * ZedSecure normally does the same, but has a self-in-tunnel mode where the
 * app's own traffic is routed into the VPN; without protection the dialer
 * would loop back into the core it is dialing for. Protecting every dialer
 * socket before connect keeps it on the underlying network in both modes.
 */
object ProtectedSocketFactory : SocketFactory() {
    private const val TAG = "ProtectedSocketFactory"

    private fun protectedSocket(): Socket {
        val socket = Socket()
        if (!VpnSocketGuard.protect(socket)) {
            Log.w(TAG, "protect() failed for dialer socket; it may loop through the VPN")
        }
        return socket
    }

    override fun createSocket(): Socket = protectedSocket()

    override fun createSocket(host: String, port: Int): Socket =
        protectedSocket().apply { connect(java.net.InetSocketAddress(host, port)) }

    override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket =
        protectedSocket().apply {
            bind(java.net.InetSocketAddress(localHost, localPort))
            connect(java.net.InetSocketAddress(host, port))
        }

    override fun createSocket(address: InetAddress, port: Int): Socket =
        protectedSocket().apply { connect(java.net.InetSocketAddress(address, port)) }

    override fun createSocket(
        address: InetAddress,
        port: Int,
        localAddress: InetAddress,
        localPort: Int,
    ): Socket = protectedSocket().apply {
        bind(java.net.InetSocketAddress(localAddress, localPort))
        connect(java.net.InetSocketAddress(address, port))
    }
}

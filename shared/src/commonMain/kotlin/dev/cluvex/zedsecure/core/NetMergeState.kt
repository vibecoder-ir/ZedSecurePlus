package dev.cluvex.zedsecure.core

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Live net-merge status for the home card, published by the
 * Android side (passive probe when idle, NetMergeController while
 * a merged session runs) and read by shared UI. Same pattern as
 * [PerAppLaneState].
 *
 * Shares are the weighted pick probabilities (link downstream
 * bandwidth, or even split) — what fraction of NEW connections
 * each network is expected to take. Bytes/picks are the measured
 * session counters, the proof on device that both networks
 * actually carried traffic.
 */
object NetMergeState {
    data class Net(
        /** "wifi" | "cellular" | "ethernet" */
        val kind: String,
        val present: Boolean = false,
        val validated: Boolean = false,
        val downKbps: Int = 0,
        /** Expected share of new connections, percent. */
        val sharePercent: Int = 0,
        /** Measured this session. */
        val picks: Long = 0,
        val bytesUp: Long = 0,
        val bytesDown: Long = 0,
        /** Measured share of session bytes (up+down across both
         *  networks), percent; 0 until traffic actually moves.
         *  Distinct from [sharePercent], the expected pick share. */
        val measuredSharePercent: Int = 0,
        /** This network's own public IP/ISP, probed with a socket
         *  bound to the physical network, bypassing TUN/config —
         *  so Wi-Fi and mobile show their real identities even
         *  while the merged tunnel exit is somewhere else. */
        val publicIp: String? = null,
        val isp: String? = null,
        val probing: Boolean = false,
        val probeFailed: Boolean = false,
    )

    data class Snapshot(
        /** Balancer SOCKS server is up and steering the config. */
        val running: Boolean = false,
        val port: Int = 0,
        val wifi: Net = Net("wifi"),
        val cellular: Net = Net("cellular"),
        val ethernet: Net = Net("ethernet"),
    ) {
        val presentCount: Int
            get() = listOf(wifi, cellular, ethernet).count { it.present }
    }

    private val _snapshot = MutableStateFlow(Snapshot())
    val snapshot: StateFlow<Snapshot> = _snapshot.asStateFlow()

    fun publish(next: Snapshot) {
        // Two publishers (balancer counters, IP/ISP probe) update
        // disjoint fields; carry probe results over counter-only
        // publishes so a pick cannot blank a probed IP.
        val prev = _snapshot.value
        fun merge(incoming: Net, old: Net): Net = when {
            !incoming.present -> incoming.copy(
                publicIp = null, isp = null, probing = false, probeFailed = false,
            )
            incoming.publicIp != null -> incoming
            else -> incoming.copy(
                publicIp = old.publicIp,
                isp = old.isp,
                probing = incoming.probing || old.probing,
                probeFailed = incoming.probeFailed || (old.probeFailed && !incoming.probing),
            )
        }
        _snapshot.value = next.copy(
            wifi = merge(next.wifi, prev.wifi),
            cellular = merge(next.cellular, prev.cellular),
            ethernet = merge(next.ethernet, prev.ethernet),
        )
    }

    /**
     * Android-side probe hook (set by NetMergeProbe at app start):
     * shared UI calls this when the connection detail sheet opens;
     * [force] bypasses the per-network cache. Null on platforms
     * without per-network sockets — the section then simply shows
     * presence/share without public IP/ISP.
     */
    var requestProbe: ((force: Boolean) -> Unit)? = null
}

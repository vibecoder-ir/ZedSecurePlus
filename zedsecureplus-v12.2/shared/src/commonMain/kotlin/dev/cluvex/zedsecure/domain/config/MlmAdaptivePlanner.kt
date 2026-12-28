package dev.cluvex.zedsecure.domain.config

import kotlinx.serialization.Serializable
import kotlin.math.max
import kotlin.math.min

/**
 * FLUX / MAE / Scout / Arena, reduced to the part Plus can honestly run:
 * a pure-Kotlin adaptive scorer over profiles Plus already has.
 *
 * In MLMVPN v1.2.49 (github.com/mlmvpn/mlmvpn_android, GPLv3 + attribution
 * term; credit: mlmvpn) FLUX races many routes and MAE learns per service
 * and per network which route works, both on top of the existing Xray
 * core — neither is a new protocol (FLUX_ARCHITECTURE.md /
 * MAE_ARCHITECTURE.md). Plus already has the data plane (xray/sing-box,
 * AutoSelect, per-app routing), so this file ports the control-plane idea
 * only: EWMA success/RTT/throughput memory keyed by network, Cloudflare-
 * cut gating, country/IP-version filtering, hysteresis so the winner does
 * not flap, and a Scout/Arena-style ranking of measured candidates.
 * No server of MLM's is contacted; candidates are the user's own profiles.
 */
object MlmAdaptivePlanner {

    @Serializable
    data class Candidate(
        val profileId: String,
        val countryCode: String = "",
        /** True when the route is fronted by Cloudflare (WS/gRPC/XHTTP on a CF edge, Worker…). */
        val cloudflareFronted: Boolean = false,
        /** 4, 6, or 0 = either/unknown. */
        val ipVersion: Int = 0,
    )

    @Serializable
    data class Memory(
        /** EWMA of connect success, 0..1. Starts neutral. */
        val successEwma: Double = 0.5,
        /** EWMA round-trip of a real proxied probe, ms; 0 = unmeasured. */
        val rttMsEwma: Double = 0.0,
        /** EWMA measured throughput, Mbit/s; 0 = unmeasured. */
        val mbpsEwma: Double = 0.0,
        val failureStreak: Int = 0,
        val lastSeenMs: Long = 0,
    ) {
        fun record(success: Boolean, rttMs: Double = 0.0, mbps: Double = 0.0, nowMs: Long): Memory {
            val a = 0.35 // EWMA weight of the newest sample
            return copy(
                successEwma = successEwma * (1 - a) + (if (success) 1.0 else 0.0) * a,
                rttMsEwma = when {
                    !success || rttMs <= 0 -> rttMsEwma
                    rttMsEwma <= 0 -> rttMs
                    else -> rttMsEwma * (1 - a) + rttMs * a
                },
                mbpsEwma = when {
                    !success || mbps <= 0 -> mbpsEwma
                    mbpsEwma <= 0 -> mbps
                    else -> mbpsEwma * (1 - a) + mbps * a
                },
                failureStreak = if (success) 0 else failureStreak + 1,
                lastSeenMs = nowMs,
            )
        }
    }

    data class Request(
        /** Wanted exit country (ISO code), blank = automatic. */
        val countryCode: String = "",
        /** 4, 6, or 0 = both. */
        val ipVersion: Int = 0,
        /** Measured on this network: Cloudflare edges are cut. */
        val cloudflareCut: Boolean = false,
        val currentProfileId: String = "",
    )

    /** Higher is better. Hard filters are applied in [rank], not here. */
    fun score(memory: Memory): Double {
        var s = memory.successEwma * 100.0
        if (memory.rttMsEwma > 0) s += max(0.0, 30.0 - memory.rttMsEwma / 20.0)
        if (memory.mbpsEwma > 0) s += min(30.0, memory.mbpsEwma)
        s -= memory.failureStreak * 8.0
        return s
    }

    /**
     * Ranked candidates for one network. [memories] is keyed by profileId
     * for that network only (MAE/FLUX learn per network; a winner on home
     * Wi-Fi proves nothing on mobile data). The current winner keeps its
     * place unless beaten by [HYSTERESIS] (15%), so reconnects do not flap
     * between near-equal routes. Empty when every candidate is filtered
     * out — the caller must say so, never silently pick a filtered route.
     */
    fun rank(
        candidates: List<Candidate>,
        memories: Map<String, Memory>,
        request: Request,
    ): List<Candidate> {
        val eligible = candidates.filter { c ->
            (request.countryCode.isBlank() ||
                c.countryCode.equals(request.countryCode, ignoreCase = true)) &&
                (request.ipVersion == 0 || c.ipVersion == 0 || c.ipVersion == request.ipVersion) &&
                !(request.cloudflareCut && c.cloudflareFronted)
        }
        val scored = eligible
            .map { it to score(memories[it.profileId] ?: Memory()) }
            .sortedByDescending { it.second }
        if (scored.isEmpty()) return emptyList()
        val current = scored.firstOrNull { it.first.profileId == request.currentProfileId }
        if (current != null && scored.first().first.profileId != current.first.profileId) {
            val beatenBy = scored.first().second - current.second
            if (beatenBy < max(0.05, current.second * HYSTERESIS)) {
                return listOf(current.first) + scored.map { it.first }
                    .filter { it.profileId != current.first.profileId }
            }
        }
        return scored.map { it.first }
    }

    private const val HYSTERESIS = 0.15
}

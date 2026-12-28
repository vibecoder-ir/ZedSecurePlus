package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.domain.config.LazyLanePolicy
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/**
 * Live per-app lane engine states for the settings UI: profileId ->
 * state, published by ZedVpnService (app module) and read by the
 * shared per-app screen. Empty when no session / no lanes.
 *
 * [details] also carries WHY (LazyLanePolicy.LaneReason) and since
 * when, so the UI never shows a bare eternal "waiting".
 *
 * Manual control: while lazy lanes are registered the service
 * installs [commandHandler]; the status line's Start/Stop button and
 * the on-demand toggle call [requestToggle] / [requestLazyEnabled].
 * Both return false when no live lazy session can honour them (not
 * connected, or an eager session), so the UI can say so instead of
 * pretending the tap did something.
 */
object PerAppLaneState {

    data class LaneDetail(
        val state: LazyLanePolicy.LaneState,
        val reason: LazyLanePolicy.LaneReason = LazyLanePolicy.LaneReason.None,
        val sinceMs: Long = 0L,
    )

    /** Implemented by ZedVpnService for the live lazy session. */
    interface CommandHandler {
        /** Start a Waiting/Stopped/Failed lane, stop a Running one.
         *  False when the lane is unknown or already Starting. */
        fun toggleLane(profileId: String): Boolean

        /** Lazy toggle flipped mid-session: OFF starts every waiting
         *  engine now; ON keeps running engines up and lets the idle
         *  timer stop them. False when not applicable live. */
        fun setLazyEnabled(enabled: Boolean): Boolean
    }

    @Volatile
    var commandHandler: CommandHandler? = null

    private val _states = MutableStateFlow<Map<String, LazyLanePolicy.LaneState>>(emptyMap())
    val states: StateFlow<Map<String, LazyLanePolicy.LaneState>> = _states.asStateFlow()

    private val _details = MutableStateFlow<Map<String, LaneDetail>>(emptyMap())
    val details: StateFlow<Map<String, LaneDetail>> = _details.asStateFlow()

    fun set(
        profileId: String,
        state: LazyLanePolicy.LaneState,
        reason: LazyLanePolicy.LaneReason = LazyLanePolicy.LaneReason.None,
        sinceMs: Long = 0L,
    ) {
        _states.update { it + (profileId to state) }
        _details.update { it + (profileId to LaneDetail(state, reason, sinceMs)) }
    }

    fun requestToggle(profileId: String): Boolean =
        runCatching { commandHandler?.toggleLane(profileId) }.getOrNull() == true

    fun requestLazyEnabled(enabled: Boolean): Boolean =
        runCatching { commandHandler?.setLazyEnabled(enabled) }.getOrNull() == true

    fun clear() {
        _states.value = emptyMap()
        _details.value = emptyMap()
    }
}

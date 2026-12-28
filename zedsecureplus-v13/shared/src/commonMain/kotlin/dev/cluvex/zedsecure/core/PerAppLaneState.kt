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
 */
object PerAppLaneState {
    private val _states = MutableStateFlow<Map<String, LazyLanePolicy.LaneState>>(emptyMap())
    val states: StateFlow<Map<String, LazyLanePolicy.LaneState>> = _states.asStateFlow()

    fun set(profileId: String, state: LazyLanePolicy.LaneState) {
        _states.update { it + (profileId to state) }
    }

    fun clear() {
        _states.value = emptyMap()
    }
}

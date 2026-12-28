package dev.cluvex.zedsecure.domain.config

/**
 * Lazy per-app lane engines (v12): heavy lane engines (Aether,
 * Firefox, Lantern, Geph, Psiphon, Tor, SSH, DNS-tunnel, Apps
 * Script, MasterDNS) start on first use of an assigned app instead
 * of at connect time, and stop after [IDLE_MS] without use. Link /
 * custom-JSON lanes are baked into the Xray front and are never
 * lazy — they cost no extra engine.
 *
 * Fail-closed throughout: while a lane engine is stopped or still
 * starting, the assigned app's flows route to its lane inbound and
 * die there; they never fall back to the main config or direct.
 * The first flow(s) after a trigger may fail until the engine is
 * up; apps retry, and the foreground trigger (UsageStats, when the
 * user granted usage access) usually starts the engine before the
 * app's first flow.
 *
 * Pure logic only, so the policy is unit-testable off-device; the
 * Android triggers (sing-box connection events, UsageStats polling,
 * idle timer) live in ZedVpnService.
 */
object LazyLanePolicy {

    /** Stop a lazy lane engine after ~3 minutes without use. */
    const val IDLE_MS = 3 * 60 * 1_000L

    /** Default for AppSettings.perAppLazyLaneEngines: ON. The whole
     *  point is not running heavy engines for apps nobody opened;
     *  the toggle is visible in per-app settings for anyone who
     *  wants every lane hot at connect time. */
    const val DEFAULT_ENABLED = true

    enum class LaneState { Eager, Waiting, Starting, Running, Stopped, Failed }

    /** Only engine lanes can be lazy; link/custom lanes ride the
     *  Xray front and are always "running". */
    fun isLazyLane(lazyEnabled: Boolean, isEngineLane: Boolean): Boolean =
        lazyEnabled && isEngineLane

    fun initialState(lazyEnabled: Boolean, isEngineLane: Boolean): LaneState =
        if (isLazyLane(lazyEnabled, isEngineLane)) LaneState.Waiting else LaneState.Eager

    /** A trigger (foreground app or first flow) starts the engine
     *  from Waiting/Stopped/Failed; never double-starts. */
    fun shouldStart(state: LaneState): Boolean =
        state == LaneState.Waiting || state == LaneState.Stopped || state == LaneState.Failed

    /** Idle stop: running, not foreground, unseen for [IDLE_MS]. */
    fun shouldStop(state: LaneState, lastSeenMs: Long, nowMs: Long, foreground: Boolean): Boolean =
        state == LaneState.Running && !foreground && lastSeenMs > 0 &&
            nowMs - lastSeenMs >= IDLE_MS

    /** Does a sing-box connection event belong to [lane]? Matches on
     *  the lane outbound tag, or on the owning package when the
     *  event carries it. */
    fun matchesConnection(lane: PerAppFront.Lane, app: String, outbound: String): Boolean =
        outbound == lane.outboundTag || (app.isNotBlank() && app in lane.packages)
}

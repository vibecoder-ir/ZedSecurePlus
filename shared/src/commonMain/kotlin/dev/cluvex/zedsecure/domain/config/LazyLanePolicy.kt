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

    /** Why a lane is in its state, shown under the status line so
     *  "waiting" is never a dead end: the user can see whether the
     *  app simply was not opened yet, usage access is missing (so
     *  only a first flow / manual start can trigger), the engine is
     *  starting, or it failed / timed out (tap to retry). */
    enum class LaneReason {
        None, AppNotOpened, NoUsageAccess, Starting, StartFailed,
        StartTimeout, IdleStopped, ManualStop, Running, Eager,
        // Lane alone degraded at plan time (same-engine clash with
        // no separate instance, duplicate lane engine, deleted /
        // unresolvable profile): blocked fail-closed, main and
        // other lanes unaffected. Not retryable live — fix the
        // assignment or main config, then reconnect.
        Degraded,
    }

    /** A Starting lane whose engine callback never arrived (hung
     *  start, dead controller) becomes Failed after this instead of
     *  "starting" forever. Generous: an Aether scan can legitimately
     *  take up to ~390s (AetherProfile.readyBudgetMs); a late success
     *  callback still flips Failed -> Running. */
    const val START_TIMEOUT_MS = 420_000L

    fun startTimedOut(state: LaneState, sinceMs: Long, nowMs: Long): Boolean =
        state == LaneState.Starting && sinceMs > 0 && nowMs - sinceMs >= START_TIMEOUT_MS

    /** Reason for a lane that has not been triggered yet. */
    fun waitingReason(usageAccessGranted: Boolean): LaneReason =
        if (usageAccessGranted) LaneReason.AppNotOpened else LaneReason.NoUsageAccess

    private val MAQUE_TYPO = Regex("(?i)\\bMAQUE\\b")

    /** Stored profile names can carry the "MAQUE" typo (v19 A54
     *  screenshot: "Lane engine: MAQUE TCP · waiting"); the protocol
     *  is MASQUE. Fix it at display time everywhere a profile name is
     *  shown in per-app UI, preserving the typed casing style. */
    fun fixMasqueTypo(name: String): String = MAQUE_TYPO.replace(name) { m ->
        when {
            m.value.all { it.isUpperCase() } -> "MASQUE"
            m.value.first().isUpperCase() -> "Masque"
            else -> "masque"
        }
    }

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

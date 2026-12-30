package dev.cluvex.zedsecure.core

import android.content.Context
import dev.cluvex.zedsecure.R
import dev.cluvex.zedsecure.ZedSecureApp
import dev.cluvex.zedsecure.data.assets.GeoAssetsRepository
import dev.cluvex.zedsecure.data.config.ConfigRepository
import dev.cluvex.zedsecure.data.config.RakhshMeta
import dev.cluvex.zedsecure.data.config.RakhshToml
import dev.cluvex.zedsecure.data.assets.GeoCodeReader
import dev.cluvex.zedsecure.domain.config.Ikev2Engine
import dev.cluvex.zedsecure.domain.config.Ikev2Profile
import dev.cluvex.zedsecure.domain.config.LocalPorts
import dev.cluvex.zedsecure.domain.config.PerAppFront
import dev.cluvex.zedsecure.domain.config.LocalProxy
import dev.cluvex.zedsecure.domain.config.ProfileSource
import dev.cluvex.zedsecure.domain.config.RoutingMigration
import dev.cluvex.zedsecure.domain.config.ServerConfig
import dev.cluvex.zedsecure.domain.config.UnsupportedTransportException
import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.domain.config.XrayJsonBuilder
import dev.cluvex.zedsecure.domain.config.autoSelectTuning
import dev.cluvex.zedsecure.domain.config.effectiveLocalProxyPort
import dev.cluvex.zedsecure.domain.config.engineRemoteDns
import dev.cluvex.zedsecure.domain.config.lanShare
import dev.cluvex.zedsecure.domain.config.singBoxDeviceOptions
import dev.cluvex.zedsecure.domain.config.toBuildOptions
import dev.cluvex.zedsecure.domain.model.AppSettings
import dev.cluvex.zedsecure.domain.model.OutboundDomainResolve
import dev.cluvex.zedsecure.domain.model.RunMode
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class StartPlanner(context: Context) {
    private val appContext = context.applicationContext
    private val container get() = (appContext as ZedSecureApp).container
    private val configRepository get() = container.configRepository
    private val settingsRepository get() = container.settingsRepository

    sealed interface Plan {
        data class Start(
            val configJson: String,
            val remark: String,
            val kind: String,
            val socksPort: Int,
            val proxyOnly: Boolean,
            val engine: String,
            val perAppLanes: List<PerAppFront.Lane> = emptyList(),
            val laneEngines: List<LaneEngine> = emptyList(),
        ) : Plan

        data class Ikev2(val remark: String, val profile: Ikev2Profile) : Plan

        data class Failure(val message: String) : Plan
    }

    fun planActive(allowProxyOnly: Boolean): Plan = plan(configRepository.activeProfile(), allowProxyOnly)

    /**
     * Geo files must be on disk BEFORE any config is built: with them
     * missing, buildOptions drops every geo rule (adult geosite
     * included) for the whole session. AppContainer seeds async at
     * startup, so a fast first connect used to plan against an empty
     * assets dir. Join that seeding here: poll briefly for the async
     * copy to land (seeding twice into the same temp file could
     * corrupt a .dat), then seed synchronously ourselves if it never
     * did. Blocking — plan() already runs on IO/Default everywhere;
     * on the main thread we only log, never block the UI.
     */
    fun ensureGeoSeeded() {
        val repo = GeoAssetsRepository(appContext)
        if (repo.allPresent()) return
        if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
            LogBus.append("W/Geo: geo files missing and plan() is on the main thread; not blocking it to seed")
            return
        }
        val deadline = System.currentTimeMillis() + GEO_SEED_JOIN_MS
        while (System.currentTimeMillis() < deadline) {
            runCatching { Thread.sleep(GEO_SEED_POLL_MS) }
            if (repo.allPresent()) return
        }
        runCatching {
            val installedAt = appContext.packageManager
                .getPackageInfo(appContext.packageName, 0).lastUpdateTime
            kotlinx.coroutines.runBlocking(kotlinx.coroutines.Dispatchers.IO) {
                repo.seedBundled(installedAt)
            }
        }.onFailure { LogBus.append("W/Geo: seeding bundled geo files failed: ${it.message}") }
        if (!repo.allPresent()) {
            LogBus.append("W/Geo: geo files still missing after seeding; geo rules will be dropped this session")
        }
    }

    fun plan(chosen: VpnProfile?, allowProxyOnly: Boolean = true): Plan {
        ensureGeoSeeded()
        activeLanes = emptyList()
        AutoSelect.clearPrepared()
        if (chosen == null) return Plan.Failure(appContext.getString(R.string.select_config_first))
        val opened = chosen.unsealed()
        // aetherShape FIRST: an over-Aether IKEv2 (Windscribe note meta)
        // must be seen as chained before any IKEv2 early-return, or the
        // system VPN would dial direct and never ride Aether. System
        // IKEv2 is only for a profile running alone; a chained inner is
        // forced onto sing-box in buildCrossChainWrapper so it can dial
        // through the carrier.
        val shape = try {
            configRepository.aetherShape(opened)
        } catch (e: Exception) {
            return Plan.Failure(messageFor(e))
        }
        var profile = (shape as? ConfigRepository.AetherShape.Replaced)?.profile ?: opened
        val aetherChain = shape as? ConfigRepository.AetherShape.Chained
        dev.cluvex.zedsecure.domain.config.AdultBlock.logRouting()
        // Adult block is always on in every mode. The platform
        // (system) IKEv2 VPN has no domain-routing layer, so no
        // adult reject rule could run there. Force the sing-box
        // form (adult reject + normal Cloudflare DoH via
        // guardForDevice) whenever it is usable; when it is not
        // (certificate auth with only a KeyChain alias, no PEM),
        // fail closed instead of connecting without the block.
        if (aetherChain == null && profile.isSystemIkev2) {
            val ikev2 = profile.ikev2Settings()
            if (ikev2 == null || !ikev2.copy(engine = Ikev2Engine.SING_BOX).isValid) {
                LogBus.append(
                    "E/AdultBlock stage=ikev2 system engine cannot enforce the " +
                        "always-on adult block and the sing-box form is unusable " +
                        "(certificate auth needs PEM material); refusing to connect without the adult routing block",
                )
                return Plan.Failure(
                    appContext.getString(R.string.ikev2_adult_block_needs_singbox),
                )
            }
            LogBus.append(
                "I/AdultBlock stage=ikev2 forced sing-box engine " +
                    "(system IKEv2 cannot enforce the always-on adult block)",
            )
            profile = profile.runnable(forceSingBoxIkev2 = true)
        }
        // Per-app lanes are resolved before every early return (IKEv2
        // included): assignments with a main profile that cannot host
        // lanes fail closed here, never silently ride the default.
        val kind = if (aetherChain != null) VpnManager.KIND_CROSS_CHAIN else engineKindOf(profile)
        when (val lanePlan = lanePlan(
            profile, kind, aetherChained = aetherChain != null,
            chainKinds = aetherChain?.let {
                setOf(engineKindOf(it.inner.unsealed()), engineKindOf(it.outer.unsealed()))
            } ?: emptySet(),
            chainProfiles = aetherChain?.let {
                listOf(it.inner.unsealed(), it.outer.unsealed())
            } ?: emptyList(),
        )) {
            is LanePlan.Failure -> {
                LogBus.append(
                    "E/Start: per-app lane plan failed: ${lanePlan.message} " +
                        "mainKind=$kind mainCustom=${profile.isCustom} " +
                        "assignments=${settingsRepository.settings.value.perAppAssignments.size}",
                )
                return Plan.Failure(lanePlan.message)
            }
            is LanePlan.Ok -> activeLanes = lanePlan.lanes
        }
        // No Plan.Ikev2 return: a system-IKEv2 profile was forced
        // onto sing-box above (or refused), so ikev2Settings() is
        // null here by construction.
        // Stealth/WStunnel cannot take an upstream proxy: the wstunnel
        // core has no such setting and the wrapper itself is the bypass,
        // so aetherShape deliberately leaves it alone/direct even when
        // its note meta says over-Aether. Keep that behaviour, but never
        // silently — the user asked for Aether and is not getting it.
        if (profile.isWsTunnel && overAetherMeta(profile)) {
            val mode = if (profile.wsTunnelSettings()?.isStealth == true) "Stealth" else "WStunnel"
            dev.cluvex.zedsecure.core.LogBus.append(
                "W/Aether: $mode profile '${profile.name}' is marked over-Aether, but " +
                    "$mode cannot dial through an upstream proxy; it will dial DIRECT, " +
                    "not over Aether",
            )
        }
        // The Aether engine may be the profile itself or only the carrier
        // of an over-Aether Psiphon/Tor/Windscribe chain.
        if ((profile.isAether || aetherChain?.outer?.isAether == true) &&
            !AetherController.isSupported(appContext)
        ) {
            return Plan.Failure(appContext.getString(R.string.aether_missing))
        }
        if (profile.isLantern && !LanternController.isSupported(appContext)) {
            return Plan.Failure(appContext.getString(R.string.lantern_missing))
        }
        if (profile.isGeph && !GephController.isSupported(appContext)) {
            return Plan.Failure(appContext.getString(R.string.geph_missing))
        }
        if (profile.isFirefox && configRepository.storedFirefoxAuth(profile.subscriptionId) == null) {
            return Plan.Failure(appContext.getString(R.string.firefox_no_session))
        }
        if (profile.appsScriptSettings()?.isValid == false) {
            return Plan.Failure(appContext.getString(R.string.apps_script_invalid))
        }
        if (profile.isWsTunnel && !WsTunnelController.isSupported(appContext)) {
            return Plan.Failure(appContext.getString(R.string.wstunnel_missing))
        }
        // Rakhsh runs alone on its embedded core: a missing core or an
        // invalid stored entry config is an explicit failure, never a
        // silent fall-through to the Xray link path.
        RakhshMeta.parse(profile.note)?.let { meta ->
            RakhshToml.validate(meta.toml)?.let { problem ->
                return Plan.Failure(appContext.getString(R.string.rakhsh_invalid, problem))
            }
            if (!RakhshNativeBridge.isSupported(appContext)) {
                return Plan.Failure(appContext.getString(R.string.rakhsh_missing))
            }
        }
        val settings = settingsRepository.settings.value
        val proxyOnly = allowProxyOnly && settings.runMode == RunMode.ProxyOnly &&
            (kind == VpnManager.KIND_XRAY || kind in PROXY_ENGINES)
        if (proxyOnly) {
            // No TUN, no front: do not bake lane inbounds into the
            // config at all — in proxy-only mode nothing authenticates
            // them, and any app could dial another app's config.
            activeLanes = emptyList()
        }
        LogBus.append(
            "I/Start: planning kind=$kind serverless=${profile.isServerless} " +
                "custom=${profile.isCustom} lanes=${activeLanes.size} proxyOnly=$proxyOnly",
        )
        // Lane engine configs first: one lane whose engine config
        // cannot build (missing Geph secret / Firefox session / ...)
        // degrades that lane alone (blocked inbound, log + status)
        // instead of failing the whole start. Marking it degraded
        // before the main config is built bakes the blocked rule.
        val laneEngineList = if (proxyOnly || activeLanes.isEmpty()) emptyList()
            else laneEngines(activeLanes)
        if (!proxyOnly && activeLanes.isNotEmpty()) {
            val builtIds = laneEngineList.map { it.profileId }.toSet()
            activeLanes = activeLanes.map { lane ->
                val p = configRepository.profile(lane.profileId)?.unsealed()
                if (!lane.degraded && p != null &&
                    engineKindOf(p) in ENGINE_LANE_KINDS &&
                    lane.profileId !in builtIds
                ) {
                    LogBus.append(
                        "E/PerApp: lane ${lane.profileId} degraded reason=engine-config-failed " +
                            "(assigned apps blocked on their lane, main and other lanes unaffected)",
                    )
                    lane.copy(degraded = true, degradedReason = "engine-config-failed")
                } else lane
            }
        }
        val configJson = try {
            when {
                aetherChain != null -> buildCrossChainWrapper(aetherChain.inner, aetherChain.outer)
                kind == VpnManager.KIND_CROSS_CHAIN -> buildCrossChainWrapper(profile)
                else -> engineConfigOf(profile, resolveServers = kind == VpnManager.KIND_XRAY)
            }
        } catch (e: Exception) {
            LogBus.append(
                "E/Start: config build failed kind=$kind serverless=${profile.isServerless}: " +
                    "${e.javaClass.simpleName}: ${e.message?.take(300)}",
            )
            return Plan.Failure(messageFor(e))
        }
        LogBus.append(
            "I/Start: config built kind=$kind serverless=${profile.isServerless} " +
                "bytes=${configJson.length} lanes=${activeLanes.size}",
        )
        dev.cluvex.zedsecure.domain.config.ImportedListeners.report(profile)
        return Plan.Start(
            configJson = configJson,
            remark = if (profile.isAutoSelect) autoSelectRemark(profile) else profile.name,
            kind = kind,
            socksPort = settings.effectiveLocalProxyPort,
            proxyOnly = proxyOnly,
            engine = if (kind == KIND_RAKHSH) "Rakhsh" else profile.engineLabel,
            perAppLanes = if (proxyOnly) emptyList() else activeLanes,
            laneEngines = laneEngineList,
        )
    }

    sealed interface LanePlan {
        data class Ok(val lanes: List<PerAppFront.Lane>) : LanePlan
        data class Failure(val message: String) : LanePlan
    }

    /** A per-app lane profile running on its own engine beside the
     *  main Xray; the service starts it on [port] (the lane socks
     *  outbound baked into the main config dials exactly there). */
    data class LaneEngine(
        val profileId: String,
        val kind: String,
        val configJson: String,
        val port: Int,
    )

    /**
     * The one per-app lane resolution, shared by [plan] (which bakes
     * the lane inbounds into the Xray config) and ZedVpnService's
     * CMD_START (the UI/tile start path hands the service only the
     * config JSON, so the service rebuilds the identical lanes from
     * current settings — deterministic ports make the two agree).
     * Any main that reaches a local SOCKS/Xray front can host lanes
     * (Xray link/custom/chain/autoselect, Aether/MASQUE, Firefox,
     * Lantern, Geph, Psiphon, Tor, SSH, DNS-tunnel, Apps Script,
     * MasterDNS, SNI-spoof, WStunnel, sing-box, cross-chain, Rakhsh):
     * the sing-box TUN front routes unassigned apps to the default
     * Xray inbound (main config, or engine front dialing the main
     * engine's SOCKS) and assigned apps to their lane inbounds.
     * Only system-VPN-only mains (OpenConnect, system IKEv2) fail
     * the whole plan. A lane that cannot run (same engine as a
     * cross-chain side with no separate instance, duplicate lane
     * engine, deleted/unresolvable profile) degrades ALONE: it
     * stays in the plan as a blocked fail-closed lane (log +
     * PerAppLaneState Failed/Degraded) while the main config and
     * every other lane proceed. Same-engine main+lane runs where
     * a separate instance/port/identity exists (see
     * [SEPARATE_INSTANCE_LANE_KINDS]: lane controller slot, lane
     * engine port, instanceTag state dir) — e.g. cross-chain
     * [xray, aether] + aether lane.
     */
    fun lanePlan(
        profile: VpnProfile,
        kind: String,
        aetherChained: Boolean,
        chainKinds: Set<String> = emptySet(),
        chainProfiles: List<VpnProfile> = emptyList(),
    ): LanePlan {
        val assignments = settingsRepository.settings.value.perAppAssignments
            .filterKeys { it != appContext.packageName }
        if (assignments.isEmpty()) return LanePlan.Ok(emptyList())
        if (!PerAppFront.supportsMainKind(kind)) {
            LogBus.append("E/PerApp: main kind=$kind is system-VPN-only and cannot host lanes")
            return LanePlan.Failure(appContext.getString(R.string.per_app_config_unsupported_main))
        }
        if (android.os.Build.VERSION.SDK_INT < android.os.Build.VERSION_CODES.Q) {
            return LanePlan.Failure(appContext.getString(R.string.per_app_config_needs_android10))
        }
        // Per-lane degradation, never whole-plan failure: a lane
        // that cannot run stays as a blocked lane (see Lane.degraded).
        val degradedReasons = mutableMapOf<String, String>()
        fun degrade(profileId: String, reason: String) {
            if (profileId !in degradedReasons) {
                degradedReasons[profileId] = reason
                LogBus.append(
                    "E/PerApp: lane $profileId degraded reason=$reason " +
                        "packages=${assignments.filterValues { it == profileId }.keys} " +
                        "(assigned apps blocked on their lane, main and other lanes unaffected)",
                )
            }
        }
        val profileIds = assignments.values.distinct().sorted()
        val profilesById = profileIds.associateWith {
            configRepository.profile(it)?.unsealed()
        }
        val engineKindById = mutableMapOf<String, String>()
        for (id in profileIds) {
            val p = profilesById[id]
            val resolvable = p?.linkServer != null || p?.isCustom == true ||
                (p != null && engineKindOf(p) in ENGINE_LANE_KINDS)
            if (!resolvable) {
                degrade(id, "unresolvable:${p?.engineLabel ?: "deleted"}")
            } else if (p != null && engineKindOf(p) in ENGINE_LANE_KINDS) {
                engineKindById[id] = engineKindOf(p)
            }
        }
        // One lane engine per kind: one lane controller slot and
        // one instanceTag state dir per kind, so a second same-kind
        // lane would clobber the first. First (profileId order)
        // wins; the rest degrade alone.
        val seenEngineKinds = mutableSetOf<String>()
        for (id in profileIds) {
            val laneKind = engineKindById[id] ?: continue
            if (id in degradedReasons) continue
            if (!seenEngineKinds.add(laneKind)) {
                degrade(id, "duplicate-engine:$laneKind")
            }
        }
        // Cross-chain main: a lane of either side's kind runs on
        // its own lane slot/port/instance dir where that exists
        // ([xray, aether] + aether lane included); kinds with a
        // native singleton (MasterDNS) or a shared identity
        // (Firefox same account) degrade that lane alone.
        var effectiveChainProfiles = chainProfiles
        val effectiveChainKinds = if (kind == VpnManager.KIND_CROSS_CHAIN || aetherChained) {
            chainKinds.ifEmpty {
                runCatching {
                    val (inner, outer) = configRepository.crossChainMembers(profile)
                    if (effectiveChainProfiles.isEmpty()) {
                        effectiveChainProfiles = listOf(inner.unsealed(), outer.unsealed())
                    }
                    setOf(engineKindOf(inner.unsealed()), engineKindOf(outer.unsealed()))
                }.getOrDefault(emptySet())
            }
        } else emptySet()
        for (id in profileIds) {
            if (id in degradedReasons) continue
            val laneKind = engineKindById[id] ?: continue
            val laneProfile = profilesById[id] ?: continue
            when {
                laneKind in effectiveChainKinds &&
                    laneKind in SEPARATE_INSTANCE_LANE_KINDS -> LogBus.append(
                    "I/PerApp: lane $id kind=$laneKind shares engine with cross-chain main " +
                        "$effectiveChainKinds; running separate lane instance " +
                        "(lane slot, lane engine port, instanceTag=lane state)",
                )
                laneKind in effectiveChainKinds && laneKind == VpnManager.KIND_FIREFOX &&
                    effectiveChainProfiles.isNotEmpty() &&
                    effectiveChainProfiles
                        .filter { engineKindOf(it) == VpnManager.KIND_FIREFOX }
                        .all { it.subscriptionId != laneProfile.subscriptionId } ->
                    LogBus.append(
                        "I/PerApp: lane $id kind=firefox shares engine with cross-chain main " +
                            "but a different account; running separate lane instance",
                    )
                laneKind in effectiveChainKinds ->
                    degrade(id, "same-engine-as-chain:$laneKind")
                // Plain engine main + same-kind lane: separate lane
                // slot/port/instance dir, except the MasterDNS
                // native singleton and a Firefox lane on the main's
                // own account (shared token refresh identity).
                laneKind == kind && laneKind == VpnManager.KIND_MASTERDNS ->
                    degrade(id, "same-engine-as-main:$laneKind")
                laneKind == kind && laneKind == VpnManager.KIND_FIREFOX &&
                    laneProfile.subscriptionId == profile.subscriptionId ->
                    degrade(id, "same-engine-as-main:$laneKind")
            }
        }
        // Serverless/MITM lane profiles keep their own DNS like a
        // Serverless main: mark them so the sing-box front/main
        // never DoH-hijacks their apps' DNS (EOF 1.1.1.1:443).
        // Raw/link lanes (no engine kind) are marked rawInjected:
        // the service registers them eager via the lane inbound
        // injected into the main/front Xray config, instead of
        // leaving them unregistered for the lazy watcher to warn
        // "no lazy engine registered" on their first flow while
        // the front routes them at that SOCKS port. Geph/Firefox
        // main + raw lane (8aa8) takes exactly this path: the
        // engine front carries the injected inbound and
        // registerRawLanes registers it eager in both lazy modes.
        val serverlessLaneIds = mutableSetOf<String>()
        val pureServerlessLaneIds = mutableSetOf<String>()
        val dohByLaneId = mutableMapOf<String, Pair<String, String>>()
        val rawInjectedLaneIds = mutableSetOf<String>()
        for (id in profileIds) {
            if (id in degradedReasons) continue
            val p = profilesById[id] ?: continue
            if (p.isCustom && p.rawPayload()?.let {
                    dev.cluvex.zedsecure.domain.config.CustomConfig.isMitmOrServerless(it)
                } == true
            ) {
                serverlessLaneIds += id
                // v31: pure Serverless (not MITM) lane DNS is
                // DoH/443 through the lane; carry the config's
                // own resolver so the phone log proves the path.
                val raw = p.rawPayload()
                if (raw != null &&
                    dev.cluvex.zedsecure.domain.config.CustomConfig.isServerless(raw)
                ) {
                    pureServerlessLaneIds += id
                    dev.cluvex.zedsecure.domain.config.CustomConfig
                        .dohResolver(raw)?.let { dohByLaneId[id] = it }
                }
            }
            if (engineKindOf(p) !in ENGINE_LANE_KINDS &&
                (p.linkServer != null || p.isCustom)
            ) {
                rawInjectedLaneIds += id
            }
        }
        if (serverlessLaneIds.isNotEmpty()) {
            LogBus.append(
                "I/PerAppDns: stage=serverless-lane own-dns-kept lanes=$serverlessLaneIds",
            )
        }
        for (id in pureServerlessLaneIds) {
            // v32: doh=<host>@<dial IP> — the IP must be the
            // config's repack redirect IP, never 1.1.1.1 (EOF).
            val doh = dohByLaneId[id]
            LogBus.append(
                "I/PerAppDns: stage=serverless-lane doh=" +
                    (doh?.first ?: "cloudflare-dns.com") +
                    "@" + (doh?.second ?: "1.1.1.1") + " lane=$id",
            )
        }
        if (rawInjectedLaneIds.isNotEmpty()) {
            LogBus.append(
                "I/PerApp: raw lanes registered via injected inbound: $rawInjectedLaneIds",
            )
        }
        if (degradedReasons.isNotEmpty()) {
            LogBus.append(
                "W/PerApp: degraded lanes (blocked, rest of plan proceeds): $degradedReasons",
            )
        }
        return LanePlan.Ok(
            PerAppFront.lanes(
                assignments, serverlessLaneIds, rawInjectedLaneIds, degradedReasons,
                pureServerlessLaneIds, dohByLaneId,
            ),
        )
    }

    /**
     * Lane resolution for a CMD_START whose config was planned
     * elsewhere (UI/tile): same active profile + settings the planner
     * saw, [kind] as handed to the service. Degrades per lane like [plan].
     */
    fun lanesForStart(kind: String): LanePlan {
        if (settingsRepository.settings.value.perAppAssignments
                .keys.all { it == appContext.packageName }
        ) {
            return LanePlan.Ok(emptyList())
        }
        val chosen = configRepository.activeProfile()
            ?: return LanePlan.Failure(appContext.getString(R.string.per_app_config_unsupported_main))
        val opened = chosen.unsealed()
        val shape = try {
            configRepository.aetherShape(opened)
        } catch (e: Exception) {
            return LanePlan.Failure(messageFor(e))
        }
        val profile = (shape as? ConfigRepository.AetherShape.Replaced)?.profile ?: opened
        val chained = shape as? ConfigRepository.AetherShape.Chained
        return lanePlan(
            profile, kind, aetherChained = chained != null,
            chainKinds = chained?.let {
                setOf(engineKindOf(it.inner.unsealed()), engineKindOf(it.outer.unsealed()))
            } ?: emptySet(),
            chainProfiles = chained?.let {
                listOf(it.inner.unsealed(), it.outer.unsealed())
            } ?: emptyList(),
        )
    }

    /** Lane engines for [lanes] (empty when every lane is a
     *  link/custom profile baked into the main config). Degraded
     *  lanes get no engine; a lane whose engine config cannot
     *  build is dropped alone (log here, blocked status from the
     *  caller/service) — never a whole-plan failure. Callers must
     *  pass the planned lanes: recomputing from assignments would
     *  resurrect degraded/clashing lanes on the CMD_START path. */
    fun laneEngines(lanes: List<PerAppFront.Lane> = activeLanes): List<LaneEngine> {
        return lanes.filterNot { it.degraded }.mapNotNull { lane ->
            val profile = configRepository.profile(lane.profileId)?.unsealed()
                ?: return@mapNotNull null
            val kind = engineKindOf(profile)
            if (kind !in ENGINE_LANE_KINDS) return@mapNotNull null
            runCatching {
                LaneEngine(
                    profileId = lane.profileId,
                    kind = kind,
                    configJson = engineConfigOf(
                        profile,
                        socksPortOverride = lane.enginePort,
                        instanceTag = "lane",
                    ),
                    port = lane.enginePort,
                )
            }.onFailure {
                LogBus.append(
                    "E/PerApp: lane ${lane.profileId} kind=$kind engine config failed: " +
                        "${it.message} (lane degraded alone, main and other lanes unaffected)",
                )
            }.getOrNull()
        }
    }

    private fun autoSelectRemark(profile: VpnProfile): String {
        val group = when (profile.autoSelectSettings()?.subscriptionId) {
            null -> appContext.getString(R.string.auto_group_all_short)
            "" -> appContext.getString(R.string.auto_group_manual_short)
            else -> profile.name
        }
        return appContext.getString(R.string.auto_notif_remark, group)
    }

    private fun messageFor(e: Exception): String {
        // Never swallow the cause: a silent generic failure left zero
        // log lines for the Serverless+per-app start refusal.
        LogBus.append("E/Start: ${e.javaClass.simpleName}: ${e.message?.take(300)}")
        return when (e) {
        is UnsupportedTransportException -> appContext.getString(R.string.transport_unsupported, e.transport)

        is dev.cluvex.zedsecure.crypto.ZsxLegacyException -> appContext.getString(R.string.zsx_legacy)
        is dev.cluvex.zedsecure.crypto.ZsxExpiredException -> appContext.getString(R.string.zsx_expired)

        is dev.cluvex.zedsecure.data.config.ProxyChainMemberMissingException ->
            appContext.getString(R.string.chain_member_missing, e.missing.joinToString(", "))

        is dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException ->
            if (e.reason == dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException.CARRIER) {
                appContext.getString(R.string.crosschain_bad_carrier, e.engine)
            } else {
                appContext.getString(R.string.crosschain_bad_dialer, e.engine)
            }

        is dev.cluvex.zedsecure.data.config.CrossChainUdpUnsupportedException ->
            appContext.getString(R.string.crosschain_udp_unsupported, e.protocol, e.carrier)
        is dev.cluvex.zedsecure.domain.config.UdpHopUnsupportedException ->
            appContext.getString(R.string.chain_udp_hop_unsupported, e.member, e.previous)
        is dev.cluvex.zedsecure.domain.config.ServerlessHopException -> appContext.getString(
            when (e.reason) {
                dev.cluvex.zedsecure.domain.config.ServerlessHopException.Reason.NotFirst -> R.string.chain_serverless_not_first
                dev.cluvex.zedsecure.domain.config.ServerlessHopException.Reason.NoServer -> R.string.chain_serverless_no_server
                dev.cluvex.zedsecure.domain.config.ServerlessHopException.Reason.NoDirectOutbound -> R.string.chain_serverless_no_direct
            },
        )
        is dev.cluvex.zedsecure.domain.config.AutoSelectNoMembersException ->
            appContext.getString(if (e.excluded > 0) R.string.auto_all_excluded else R.string.auto_no_members)
        else -> appContext.getString(R.string.config_invalid)
        }
    }

    fun engineKindOf(profile: VpnProfile): String = when {
        RakhshMeta.parse(profile.note) != null -> KIND_RAKHSH
        profile.isCrossChain -> VpnManager.KIND_CROSS_CHAIN
        profile.psiphonSettings() != null -> VpnManager.KIND_PSIPHON
        profile.dnsTunnelSettings()?.isDohOnly == true -> VpnManager.KIND_XRAY
        profile.dnsTunnelSettings() != null -> VpnManager.KIND_DNS_TUNNEL
        profile.masterDnsSettings() != null -> VpnManager.KIND_MASTERDNS
        profile.openConnectSettings() != null -> VpnManager.KIND_OPENCONNECT
        profile.ikev2Settings() != null -> VpnManager.KIND_IKEV2
        profile.isTor -> VpnManager.KIND_TOR
        profile.sshSettings() != null -> VpnManager.KIND_SSH
        profile.sniSpoofSettings() != null -> VpnManager.KIND_SNISPOOF
        profile.isSingBoxConfig -> VpnManager.KIND_SINGBOX
        profile.isAether -> VpnManager.KIND_AETHER
        profile.isLantern -> VpnManager.KIND_LANTERN
        profile.isGeph -> VpnManager.KIND_GEPH
        profile.isFirefox -> VpnManager.KIND_FIREFOX
        profile.isAppsScript -> VpnManager.KIND_APPS_SCRIPT
        profile.isWsTunnel -> VpnManager.KIND_WSTUNNEL
        else -> VpnManager.KIND_XRAY
    }

    private fun engineConfigOf(
        profile: VpnProfile,
        carrier: Boolean = false,
        resolveServers: Boolean = false,
        socksPortOverride: Int = 0,
        instanceTag: String = "",
    ): String {
        RakhshMeta.parse(profile.note)?.let { meta ->
            // Route + full entry TOML; the service promotes the route,
            // moves the loopback inbound to its SOCKS port and hands
            // the runtime copy to the embedded core.
            return org.json.JSONObject().apply {
                put("carrier", meta.route.carrier)
                put("address", meta.route.address)
                put("toml", meta.toml)
            }.toString()
        }
        profile.sniSpoofSettings()?.let { sniSpoof ->
            val geoReady = GeoAssetsRepository(appContext).allPresent()
            val xray = profile.toXrayConfigJson(
                settingsRepository.settings.value.buildOptions(geoReady, carrier),
            )
            return org.json.JSONObject().apply {
                put("xray", org.json.JSONObject(xray))
                put("sni", org.json.JSONObject().apply {
                    put("fakeSni", sniSpoof.fakeSni)
                    put("cleanIp", sniSpoof.cleanIp)
                })
            }.toString()
        }
        if (profile.isTor) return "tor"
        // The selection travels as the engine config: blank tag = auto,
        // a tag pins the core to that one radiance server (-server).
        profile.lanternSettings()?.let {
            return kotlinx.serialization.json.Json.encodeToString(
                ProfileSource.Lantern.serializer(), it,
            )
        }
        profile.gephSettings()?.let { settings ->
            // The secret is unsealed here, at plan time, and travels
            // only in the engine config to the service (same handoff
            // as every other credential-bearing config); the profile
            // itself never holds it.
            val secret = configRepository.storedGephSecret(profile.subscriptionId)
                ?: throw IllegalStateException("geph profile has no stored account secret")
            if (!GephController.isSupported(appContext)) {
                throw IllegalStateException("geph core is not available on this device")
            }
            return kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.GephProfile.serializer(),
                settings.copy(secret = secret),
            )
        }
        profile.firefoxSettings()?.let { settings ->
            val auth = configRepository.storedFirefoxAuth(profile.subscriptionId)
                ?: throw IllegalStateException("firefox profile has no stored session")
            return org.json.JSONObject().apply {
                put("subId", profile.subscriptionId)
                put(
                    "settings",
                    org.json.JSONObject(
                        kotlinx.serialization.json.Json.encodeToString(
                            dev.cluvex.zedsecure.domain.config.FirefoxProfileSettings.serializer(),
                            settings,
                        ),
                    ),
                )
                put("auth", org.json.JSONObject(auth.toStoredJson()))
            }.toString()
        }
        profile.wsTunnelSettings()?.let { ws ->
            // Wrapper like SNI spoof: the xray/sing-box config (OpenVPN
            // dialing the local proxy port) plus the sidecar settings.
            val geoReady = GeoAssetsRepository(appContext).allPresent()
            val xray = profile.toXrayConfigJson(
                settingsRepository.settings.value.buildOptions(geoReady, carrier),
            )
            return org.json.JSONObject().apply {
                put("xray", org.json.JSONObject(xray))
                put("ws", org.json.JSONObject(
                    kotlinx.serialization.json.Json.encodeToString(
                        dev.cluvex.zedsecure.domain.config.WsTunnelProfile.serializer(), ws,
                    ),
                ))
            }.toString()
        }
        profile.aetherSettings()?.let {
            return kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.AetherProfile.serializer(), it,
            )
        }
        profile.appsScriptSettings()?.let {
            return kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.AppsScriptProfile.serializer(), it.normalized(),
            )
        }
        (profile.source as? dev.cluvex.zedsecure.domain.config.ProfileSource.SingBoxConfig)?.let { src ->

            val s = settingsRepository.settings.value
            return dev.cluvex.zedsecure.domain.config.SingBoxConfigs.prepareForDevice(
                src.json,
                ipv6 = s.enableIpv6,
                device = s.singBoxDeviceOptions(),
                lan = s.lanShare(),
            ).json
        }
        profile.sshSettings()?.let {
            return kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.SshProfile.serializer(), it,
            )
        }
        profile.psiphonSettings()?.let { psiphon ->
            val dataDir = java.io.File(
                appContext.filesDir,
                if (instanceTag.isBlank()) "psiphon" else "psiphon-$instanceTag",
            ).apply { mkdirs() }
            return dev.cluvex.zedsecure.domain.config.PsiphonConfigBuilder.build(
                profile = psiphon,
                dataDirPath = dataDir.absolutePath,
                socksPort = if (socksPortOverride > 0) socksPortOverride else freePort(LocalPorts.PSIPHON_SOCKS),
                httpPort = freePort(LocalPorts.PSIPHON_HTTP),
            )
        }
        profile.masterDnsSettings()?.let {
            return kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.MasterDnsProfile.serializer(), it,
            )
        }
        profile.openConnectSettings()?.let {
            return kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.OpenConnectProfile.serializer(), it,
            )
        }
        profile.ikev2Settings()?.let {
            return kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.Ikev2Profile.serializer(), it,
            )
        }
        profile.dnsTunnelSettings()?.let { dnsTunnel ->
            val s = settingsRepository.settings.value
            if (dnsTunnel.isDohOnly) {
                // Standalone DoH: DNS-only Xray config, direct egress.
                // No tunnel domain/key exists to dial.
                return XrayJsonBuilder.buildDohOnly(
                    dnsTunnel.dohUrl,
                    socksPort = s.effectiveLocalProxyPort,
                    options = s.buildOptions(GeoAssetsRepository(appContext).allPresent(), carrier),
                )
            }
            // Resolvers live inside each config (scanned per config,
            // no shared pool): keep the profile's own list so the
            // controller sees exactly what the sheet saved.
            var effective = dnsTunnel

            val workers = when (s.dnsWorkerMode) {
                "two" -> 2; "three" -> 3; "five" -> 5; else -> 0
            }
            if (workers > 0) {
                effective = effective.copy(
                    resolverMode = dev.cluvex.zedsecure.domain.config.DnsTunnelProfile.MODE_ROUND_ROBIN,
                    rrSpreadCount = workers,
                )
            }
            return kotlinx.serialization.json.Json.encodeToString(
                dev.cluvex.zedsecure.domain.config.DnsTunnelProfile.serializer(), effective,
            )
        }
        val geoReady = GeoAssetsRepository(appContext).allPresent()
        val settings = settingsRepository.settings.value
        if (profile.isAutoSelect) {
            val build = configRepository.buildAutoSelectConfig(
                profile,
                settings.buildOptions(geoReady, carrier),
                settings.autoSelectTuning(),
            )
            AutoSelect.prepare(profile.id, build.memberProfiles)
            return build.json
        }
        val options = settings.buildOptions(geoReady, carrier, if (resolveServers) profile else null)

        return if (profile.proxyChainSettings() != null) {
            configRepository.buildChainConfig(profile, options)
        } else {
            profile.toXrayConfigJson(options)
        }
    }

    private val reserved = mutableSetOf<Int>()
    private var activeLanes: List<PerAppFront.Lane> = emptyList()

    private fun freePort(preferred: Int): Int = LocalPortPicker.pick(preferred, reserved).also { reserved += it }

    private fun buildCrossChainWrapper(profile: VpnProfile): String {
        val (inner, outer) = configRepository.crossChainMembers(profile)
        return buildCrossChainWrapper(inner, outer)
    }

    /** Over-Aether flag carried in the note meta (Windscribe/Proton). */
    private fun overAetherMeta(profile: VpnProfile): Boolean =
        dev.cluvex.zedsecure.domain.config.WindscribeMeta.parse(profile.note)?.overAether == true ||
            dev.cluvex.zedsecure.domain.config.ProtonMeta.parse(profile.note)?.second == true

    private fun buildCrossChainWrapper(rawInner: VpnProfile, outer: VpnProfile): String {
        // A chained inner must dial through the carrier. System IKEv2
        // cannot (it dials direct), so force it onto sing-box, whose
        // endpoint takes the carrier detour in withCarrierProxy. If the
        // forced form is unusable (certificate auth with only a
        // KeyChain alias, no PEM), fail closed instead of leaking direct.
        val unsealedInner = rawInner.unsealed()
        if (unsealedInner.isSystemIkev2) {
            val settings = unsealedInner.ikev2Settings()
            if (settings == null || !settings.copy(engine = Ikev2Engine.SING_BOX).isValid) {
                dev.cluvex.zedsecure.core.LogBus.append(
                    "E/Aether: chained IKEv2 profile '${unsealedInner.name}' cannot run on " +
                        "sing-box (certificate auth needs PEM material, not a system alias); " +
                        "refusing to dial direct outside the carrier",
                )
                throw IllegalStateException(
                    "chained IKEv2 profile cannot run on sing-box; refusing direct system IKEv2",
                )
            }
            dev.cluvex.zedsecure.core.LogBus.append(
                "I/Aether: chained IKEv2 profile '${unsealedInner.name}' forced to sing-box " +
                    "so it dials via the carrier, not the direct system VPN",
            )
        }
        val inner = unsealedInner.runnable(forceSingBoxIkev2 = true)
        // Stealth/WStunnel has no upstream-proxy setting; as a chain
        // inner it would dial direct around the carrier. Fail closed
        // (alone it stays direct, with the warning in plan()).
        if (inner.isWsTunnel) {
            throw dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException(
                dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException.DIALER, inner.name,
            )
        }
        if (inner.isTor &&
            !dev.cluvex.zedsecure.core.tor.TorConfigBuilder.supportsUpstreamProxy(
                settingsRepository.settings.value,
            )
        ) {
            throw dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException(
                dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException.DIALER, inner.name,
            )
        }
        // Lantern has no upstream-proxy setting, so it can only ever be
        // the carrier; canDialThroughProxy already keeps it out of the
        // picker, this guards hand-built/imported pairs.
        if (inner.isLantern) {
            throw dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException(
                dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException.DIALER, inner.name,
            )
        }
        // Geph likewise: no upstream-proxy setting, direct only. It
        // can be the carrier (outer), never the inner.
        if (inner.isGeph) {
            throw dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException(
                dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException.DIALER, inner.name,
            )
        }
        // The Apps Script relay dials Google fronted and protected;
        // it has no upstream-proxy dial path, so as a chain inner it
        // would bypass the carrier. It can be the carrier (outer).
        if (inner.isAppsScript) {
            throw dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException(
                dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException.DIALER, inner.name,
            )
        }
        // The embedded Rakhsh core takes no upstream proxy and is not
        // wired as a chain carrier; it runs alone or not at all.
        if (RakhshMeta.parse(inner.note) != null) {
            throw dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException(
                dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException.DIALER, inner.name,
            )
        }
        if (RakhshMeta.parse(outer.note) != null) {
            throw dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException(
                dev.cluvex.zedsecure.data.config.CrossChainUnsupportedException.CARRIER, outer.name,
            )
        }
        return org.json.JSONObject().apply {
            put("innerKind", engineKindOf(inner))
            put("inner", engineConfigOf(inner))
            put("outerKind", engineKindOf(outer))

            put("outer", engineConfigOf(outer, carrier = true))
        }.toString()
    }

    fun engineFront(
        enginePort: Int,
        onion: Boolean = false,
        udp: Boolean = false,
        egress: XrayJsonBuilder.EngineEgress? = null,
        blockedPorts: String = "",
        lanes: List<PerAppFront.Lane> = activeLanes,
        authUser: String = "",
        authPass: String = "",
        // Apps Script/MHR main only (bridgeEngine decides): plain
        // TCP DNS in the front, its block-doh refuses DoH hosts.
        plainDns: Boolean = false,
    ): String {
        ensureGeoSeeded()
        val settings = settingsRepository.settings.value
        // Lane inbounds/outbounds are baked from [lanes] via
        // buildOptions; the service passes its perAppLanes because
        // its planner instance never ran plan().
        val previous = activeLanes
        activeLanes = lanes
        try {
            return XrayJsonBuilder.buildEngineFront(
                XrayJsonBuilder.EngineFront(enginePort, onion, udp, egress, authUser, authPass),
                LocalProxy.SOCKS_PORT,
                settings.buildOptions(GeoAssetsRepository(appContext).allPresent())
                    .copy(blockedPorts = blockedPorts),
                settings.engineRemoteDns(),
                plainDns = plainDns,
            )
        } finally {
            activeLanes = previous
        }
    }

    private fun AppSettings.buildOptions(
        geoReady: Boolean,
        carrier: Boolean = false,
        resolveFor: VpnProfile? = null,
    ): XrayJsonBuilder.BuildOptions {
        val rulesets = RoutingMigration.effectiveRulesets(this)
        val lanes = if (carrier) emptyList() else activeLanes
        val ruleOutbounds = configRepository.resolveRuleOutbounds(rulesets) +
            lanes.filterNot { it.degraded }.mapNotNull { lane ->
                // Unsealed, like lanePlan: a sealed lane profile
                // must still bake its outbound, or its injected
                // lane inbound routes to a missing/dead outbound.
                configRepository.profile(lane.profileId)?.unsealed()?.linkServer
                    ?.let { "profile:${lane.profileId}" to it }
            }.toMap()
        val ruleGroups = if (carrier) emptyMap() else configRepository.resolveRuleGroups(rulesets, autoSelectExcludedCountries.toSet())
        val hosts = if (resolveFor != null && outboundDomainResolve != OutboundDomainResolve.DoNotResolve) {
            resolveServerHosts(physicalServersOf(resolveFor) + ruleOutbounds.values, preferIpv6)
        } else emptyMap()
        val customRuleOutbounds = lanes.filterNot { it.degraded }.mapNotNull { lane ->
            // Unsealed, like lanePlan (see ruleOutbounds above):
            // a sealed raw/serverless lane still registers its
            // outbound beside the injected lane inbound.
            val p = configRepository.profile(lane.profileId)?.unsealed()
            if (p?.isCustom == true) p.rawPayload()?.let { "profile:${lane.profileId}" to it } else null
        }.toMap()
        val laneSocks = lanes.mapNotNull { lane ->
            val p = configRepository.profile(lane.profileId)?.unsealed()
            // Degraded lane: dead lane-engine SOCKS outbound behind
            // its blocked inbound rule — fail closed, never the
            // builder's "proxy" fallback to the main config.
            if (lane.degraded || (p != null && engineKindOf(p) in ENGINE_LANE_KINDS)) {
                "profile:${lane.profileId}" to
                    XrayJsonBuilder.LaneSocks(lane.enginePort)
            } else null
        }.toMap()
        return toBuildOptions(
            laneSocksOutbounds = laneSocks,
            customRuleOutbounds = customRuleOutbounds,
            geoAssetsAvailable = geoReady,
            geoCodes = if (geoReady) GeoCodeReader.readFor(GeoAssetsRepository(appContext).assetDir, rulesets) else null,
            carrier = carrier,
            ruleOutbounds = ruleOutbounds,
            ruleGroups = ruleGroups,
            resolvedServerHosts = hosts,
            networkType = NetworkKind.current(appContext),
        ).let {
            if (carrier) it.copy(lan = null, appendHttpProxy = false)
            else it.copy(
                appInbounds = lanes.map { lane ->
                    XrayJsonBuilder.AppInbound(
                        lane.inboundTag, lane.xrayPort, "profile:${lane.profileId}",
                        blocked = lane.degraded,
                    )
                },
            )
        }
    }

    private fun physicalServersOf(profile: VpnProfile): List<ServerConfig> {
        val server = when (profile.source) {
            is ProfileSource.ProxyChain -> profile.proxyChainSettings()?.firstOrNull()
                ?.let { configRepository.profile(it) }
                ?.linkServer
            else -> profile.linkServer
        }
        return listOfNotNull(server)
    }

    private fun resolveServerHosts(servers: Collection<ServerConfig>, preferIpv6: Boolean): Map<String, List<String>> {
        val hosts = servers.map { it.address.trim() }
            .filter { it.isNotEmpty() && !XrayJsonBuilder.isIpLiteral(it) }
            .distinct()
        if (hosts.isEmpty()) return emptyMap()
        val pool = Executors.newFixedThreadPool(hosts.size.coerceAtMost(4))
        return try {
            val pending = hosts.associateWith { host ->
                pool.submit(Callable { guardedLookup(host) })
            }
            val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(RESOLVE_BUDGET_MS)
            pending.mapNotNull { (host, future) ->
                val left = (deadline - System.nanoTime()).coerceAtLeast(0)
                val addresses = runCatching { future.get(left, TimeUnit.NANOSECONDS) }.getOrNull()
                    ?: return@mapNotNull null
                orderAddresses(addresses, preferIpv6).takeIf { it.isNotEmpty() }?.let { host to it }
            }.toMap()
        } finally {
            pool.shutdownNow()
        }
    }

    private fun guardedLookup(host: String): List<InetAddress> {
        val found = InetAddress.getAllByName(host).toList()
        val clean = found.filterNot { dev.cluvex.zedsecure.domain.config.DnsGuard.isPoisoned(it.hostAddress.orEmpty()) }
        if (clean.isNotEmpty() || found.isEmpty()) return clean
        dev.cluvex.zedsecure.core.LogBus.append(
            "W/DNS: $host resolved to ${found.joinToString { it.hostAddress.orEmpty() }}, a filtering block page; asking DNS over HTTPS instead",
        )
        val real = kotlinx.coroutines.runBlocking { dev.cluvex.zedsecure.domain.config.DnsGuard.lookup(host) }
        if (real == null) {
            dev.cluvex.zedsecure.core.LogBus.append("W/DNS: no clean address for $host; the core resolves it on its own")
            return emptyList()
        }
        dev.cluvex.zedsecure.core.LogBus.append("I/DNS: $host is $real by DNS over HTTPS")
        return listOf(InetAddress.getByName(real))
    }

    private fun orderAddresses(addresses: List<InetAddress>, preferIpv6: Boolean): List<String> {
        val v4 = addresses.filterIsInstance<Inet4Address>().mapNotNull { it.hostAddress }
        if (!preferIpv6) return v4.distinct()
        val v6 = addresses.filterIsInstance<Inet6Address>().mapNotNull { it.hostAddress?.substringBefore('%') }
        return (v6 + v4).distinct()
    }

    companion object {
        private const val RESOLVE_BUDGET_MS = 2_500L

        // Join budget for AppContainer's async geo seeding before
        // seeding synchronously ourselves (see ensureGeoSeeded).
        private const val GEO_SEED_JOIN_MS = 3_000L
        private const val GEO_SEED_POLL_MS = 100L

        // Engine kind for Rakhsh profiles (VpnManager has no constant
        // for it yet; the string is the contract with ZedVpnService).
        const val KIND_RAKHSH = "rakhsh"

        /** Engine kinds that can run as a per-app lane beside the
         *  main Xray (service starts them via the cross-chain outer
         *  starters, socks-only). */
        val ENGINE_LANE_KINDS = setOf(
            VpnManager.KIND_AETHER,
            VpnManager.KIND_LANTERN,
            VpnManager.KIND_GEPH,
            VpnManager.KIND_FIREFOX,
            VpnManager.KIND_APPS_SCRIPT,
            VpnManager.KIND_PSIPHON,
            VpnManager.KIND_TOR,
            VpnManager.KIND_SSH,
            VpnManager.KIND_DNS_TUNNEL,
            VpnManager.KIND_MASTERDNS,
        )

        /** Lane kinds that can run beside a main/cross-chain side
         *  of the same kind: dedicated lane controller slot in
         *  ZedVpnService, deterministic lane engine port, and
         *  instanceTag=lane state (aether-lane / lantern-lane /
         *  tunnel-lane / tor-lane / psiphon-lane dirs, dnscore-lane
         *  work dir; SSH/Apps Script are in-memory per instance).
         *  MasterDNS is a native singleton and Firefox shares a
         *  token-refresh identity per account, so those clash
         *  lanes degrade alone instead (Firefox with a different
         *  account than the chain side is allowed in lanePlan). */
        val SEPARATE_INSTANCE_LANE_KINDS = setOf(
            VpnManager.KIND_AETHER,
            VpnManager.KIND_LANTERN,
            VpnManager.KIND_GEPH,
            VpnManager.KIND_APPS_SCRIPT,
            VpnManager.KIND_PSIPHON,
            VpnManager.KIND_TOR,
            VpnManager.KIND_SSH,
            VpnManager.KIND_DNS_TUNNEL,
        )

        val PROXY_ENGINES = setOf(
            VpnManager.KIND_PSIPHON,
            VpnManager.KIND_DNS_TUNNEL,
            VpnManager.KIND_MASTERDNS,
            VpnManager.KIND_TOR,
            VpnManager.KIND_SSH,
            VpnManager.KIND_AETHER,
            VpnManager.KIND_LANTERN,
            VpnManager.KIND_GEPH,
            VpnManager.KIND_FIREFOX,
            VpnManager.KIND_APPS_SCRIPT,
            KIND_RAKHSH,
        )
    }
}

package dev.cluvex.zedsecure.core

import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.Looper
import android.os.ParcelFileDescriptor
import dev.cluvex.zedsecure.core.AppLog as Log
import dev.amirzr.flutter_v2ray_client.v2ray.core.HevTunCore
import dev.cluvex.zedsecure.R
import dev.cluvex.zedsecure.data.settings.SettingsRepository
import dev.cluvex.zedsecure.domain.config.LocalPorts
import dev.cluvex.zedsecure.domain.config.RoutingMigration
import dev.cluvex.zedsecure.domain.model.AppSettings
import dev.cluvex.zedsecure.domain.model.RulesetItem
import dev.cluvex.zedsecure.domain.model.VpnBypassLan
import dev.cluvex.zedsecure.domain.model.VpnInterfaceAddress
import dev.cluvex.zedsecure.domain.config.XrayJsonBuilder
import dev.cluvex.zedsecure.domain.config.effectiveLocalProxyPort
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject

class ZedVpnService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var tun: ParcelFileDescriptor? = null
    private var statsJob: Job? = null
    private var notifSettingsJob: Job? = null
    private var lastDownBps = 0L
    private var lastUpBps = 0L
    private var lastTotalDown = 0L
    private var lastTotalUp = 0L
    private var remark: String = ""
    private val notifications by lazy { VpnNotifications(this) }

    private var stage: VpnNotifications.Stage = VpnNotifications.Stage.Preparing

    private var connectWhen: Long = 0L

    private var showSpeed: Boolean = true
    private var livePromotion: Boolean = true
    private var bentoCard: Boolean = false
    private var notifChip: dev.cluvex.zedsecure.domain.model.NotifChip =
        dev.cluvex.zedsecure.domain.model.NotifChip.Speed
    private var psiphon: PsiphonController? = null
    private var dnsTunnel: DnsTunnelController? = null
    private var masterDns: MasterDnsController? = null
    private var tor: dev.cluvex.zedsecure.core.tor.TorController? = null
    private var aether: AetherController? = null
    private var outerAether: AetherController? = null
    private var lantern: LanternController? = null
    private var outerLantern: LanternController? = null
    private var geph: GephController? = null
    private var outerGeph: GephController? = null
    private var firefox: FirefoxController? = null
    private var outerFirefox: FirefoxController? = null
    private var appsScript: AppsScriptController? = null
    @Volatile private var mainMhrProfile: dev.cluvex.zedsecure.domain.config.AppsScriptProfile? = null
    private var outerAppsScript: AppsScriptController? = null
    private var ssh: SshController? = null
    private var sniSpoof: SniSpoofController? = null
    private var wsTunnel: WsTunnelController? = null
    @Volatile private var rakhshStarted = false
    private var rakhshConfigFile: java.io.File? = null

    @Volatile
    private var sniSpoofEdge: String? = null
    private var openConnect: OpenConnectController? = null
    private var singBox: SingBoxEngine? = null
    private var perAppLanes: List<dev.cluvex.zedsecure.domain.config.PerAppFront.Lane> = emptyList()

    private var singBoxLastUp = 0L
    private var singBoxLastDown = 0L
    private var kind: String = VpnManager.KIND_XRAY
    private var engineName: String = dev.cluvex.zedsecure.domain.config.VpnProfile.ENGINE_XRAY

    private var outerPsiphon: PsiphonController? = null
    private var outerTor: dev.cluvex.zedsecure.core.tor.TorController? = null
    private var outerSsh: SshController? = null
    private var outerDnsTunnel: DnsTunnelController? = null
    private var outerMasterDns: MasterDnsController? = null

    // Dedicated per-app lane slots, separate from main AND
    // cross-chain outer/inner slots: a lane of the same kind as a
    // chain side ([xray, aether] main + aether lane) runs beside
    // it on its lane port / instanceTag=lane state instead of
    // clobbering outerAether (which killed the whole per-app plan
    // or the carrier). One lane engine per kind (planner degrades
    // duplicates), so one slot per kind is enough.
    private var laneAether: AetherController? = null
    private var laneLantern: LanternController? = null
    private var laneGeph: GephController? = null
    private var laneFirefox: FirefoxController? = null
    private var laneAppsScript: AppsScriptController? = null
    private var lanePsiphon: PsiphonController? = null
    private var laneTor: dev.cluvex.zedsecure.core.tor.TorController? = null
    private var laneSsh: SshController? = null
    private var laneDnsTunnel: DnsTunnelController? = null
    private var laneMasterDns: MasterDnsController? = null

    // Domain/IP kill switch blocklist-only mode (main VPN off).
    @Volatile private var blocklistOnly = false
    @Volatile private var suppressBlocklistResume = false

    // Lazy per-app lane engines (see LazyLanePolicy).
    private var lazyLaneEngines: List<StartPlanner.LaneEngine> = emptyList()
    private val lazyLaneStates =
        java.util.concurrent.ConcurrentHashMap<String, dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneState>()
    private val lazyLaneLastSeen = java.util.concurrent.ConcurrentHashMap<String, Long>()
    private val lazyLaneSince = java.util.concurrent.ConcurrentHashMap<String, Long>()
    private val lazyLaneReasons =
        java.util.concurrent.ConcurrentHashMap<String, dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneReason>()
    private val lazyLaneWarnedNoEngine =
        java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
    // Raw/link lanes registered eager via their injected Xray
    // lane inbound (no engine to lazy-start). profileId -> lane.
    // A flow for one of these is routed, never "no lazy engine".
    private val registeredRawLanes =
        java.util.concurrent.ConcurrentHashMap<String, dev.cluvex.zedsecure.domain.config.PerAppFront.Lane>()
    private var lazyLaneCommandHandler:
        dev.cluvex.zedsecure.core.PerAppLaneState.CommandHandler? = null
    private var lazyLaneJob: Job? = null
    @Volatile private var lazyForegroundPackage: String = ""
    private var crossOuterKind: String? = null
    private var crossInnerKind: String? = null
    @Volatile private var carrierOnFront = false

    @Volatile private var userStop = false
    private var killSwitchEnabled = false

    private var killSwitchActive = false

    @Volatile private var reconnecting = false
    private var geoReloadJob: Job? = null
    private var holdWatch: android.net.ConnectivityManager.NetworkCallback? = null
    private val holdNetworks = java.util.Collections.synchronizedSet(HashSet<android.net.Network>())
    private var retryJob: Job? = null
    private var attemptJob: Job? = null
    @Volatile private var attemptStartedAt = 0L
    private var retryDelayMs = RETRY_FIRST_MS

    private var connected = false

    private var proxyOnly = false
    private var localAuth: dev.cluvex.zedsecure.domain.config.LocalProxyAuth.Credentials? = null

    private var autoSelectSession = false
    private var networkWatch: android.net.ConnectivityManager.NetworkCallback? = null
    private var networkTypeWatch: android.net.ConnectivityManager.NetworkCallback? = null
    private var underlyingWatch: android.net.ConnectivityManager.NetworkCallback? = null
    @Volatile private var underlyingNetwork: android.net.Network? = null
    private var underlyingJob: kotlinx.coroutines.Job? = null
    private var networkTypeJob: Job? = null
    @Volatile private var builtNetworkType: String? = null
    @Volatile private var swappingCore = false

    private val startLock = kotlinx.coroutines.sync.Mutex()

    private var hevIpv4: String = VpnInterfaceAddress.Option2.ipv4Client
    private var hevIpv6: String? = null
    private var hevLogLevel: String = HevTunCore.DEFAULT_LOG_LEVEL
    private var hevRwTimeout: String = HevTunCore.DEFAULT_RW_TIMEOUT

    private var useZepTun: Boolean = true

    private var appGuard: FlowGuard? = null

    private var localProxyPort: Int = LocalPorts.XRAY_SOCKS

    override fun attachBaseContext(base: Context) {
        val tag = SettingsRepository.readLanguageTag(base)
        super.attachBaseContext(dev.cluvex.zedsecure.core.platform.LocaleManager.wrap(base, tag))
    }

    override fun onCreate() {
        super.onCreate()
        current = this
        VpnSocketGuard.service = this
        notifications.createChannel()
        watchScreen()

        XrayController.warmUp(this)
        XrayController.onCoreShutdown = { onTunnelFailed(null) }
        FrontCore.onLost = { onTunnelFailed(null) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastCommandId = startId
        val command = intent?.getStringExtra(VpnManager.EXTRA_COMMAND)

        if (command != VpnManager.CMD_STOP) {
            val wentForeground = runCatching {
                startInForeground(
                    if (connected) connectedNotification(0, 0, 0, 0) else connectingNotification(),
                )
            }.isSuccess
            if (!wentForeground) {
                Log.w(TAG, "could not enter the foreground; standing down")
                VpnManager.onError(getString(R.string.engine_missing_config))
                stopSelf()
                return START_NOT_STICKY
            }
        }
        when {
            command == VpnManager.CMD_START -> {
                val config = intent.getStringExtra(VpnManager.EXTRA_CONFIG)
                    ?: intent.getStringExtra(VpnManager.EXTRA_CONFIG_PATH)?.let { path ->

                        runCatching { java.io.File(path).let { f -> f.readText().also { f.delete() } } }
                            .getOrNull()
                    }
                remark = intent.getStringExtra(VpnManager.EXTRA_REMARK).orEmpty()
                val socksPort = intent.getIntExtra(VpnManager.EXTRA_SOCKS_PORT, LocalPorts.XRAY_SOCKS)
                kind = intent.getStringExtra(VpnManager.EXTRA_KIND) ?: VpnManager.KIND_XRAY
                engineName = intent.getStringExtra(VpnManager.EXTRA_ENGINE) ?: dev.cluvex.zedsecure.domain.config.VpnProfile.ENGINE_XRAY
                proxyOnly = intent.getBooleanExtra(VpnManager.EXTRA_PROXY_ONLY, false)
                if (config.isNullOrBlank()) {
                    VpnManager.onError(getString(R.string.engine_missing_config))
                    stopForeground(Service.STOP_FOREGROUND_REMOVE)
                    stopSelf()
                    return START_NOT_STICKY
                }

                if (Ikev2Controller.isActive) Ikev2Controller.stop(this)
                // Single-VPN hand-off: blocklist TUN stops, main
                // tunnel takes over with the list merged in routing.
                stopBlocklistForHandoff()
                refreshBrowserDialerMode()
                resetSessionState()
                stage = VpnNotifications.Stage.Preparing
                startMark = stopRequests.get()
                startInForeground(connectingNotification())
                val startKind = kind
                val startProxyOnly = proxyOnly
                scope.launch {
                    startLock.withLock {
                        awaitTeardown()
                        if (tun != null) stopEngines()
                        // The UI/tile path hands over only the config
                        // JSON — per-app lanes never travelled with it,
                        // so the front never started and assigned apps
                        // silently took the main config. Rebuild the
                        // identical lanes here from current settings
                        // (deterministic ports match the inbounds the
                        // planner baked into the config); widget/boot/
                        // always-on already set them from the plan.
                        if (!startProxyOnly && !rebuildPerAppLanes(startKind, config)) {
                            return@withLock
                        }
                        // Planned lanes only: recomputing from
                        // assignments would resurrect degraded /
                        // clashing lanes. A lane config failure
                        // degrades that lane (blocked inbound),
                        // never the whole start.
                        val laneEngines = if (startProxyOnly) emptyList()
                            else runCatching {
                                StartPlanner(this@ZedVpnService).laneEngines(perAppLanes)
                            }.getOrElse {
                                LogBus.append(
                                    "E/PerApp: lane engine config failed: ${it.message} " +
                                        "(lanes degraded blocked, main proceeds)",
                                )
                                emptyList()
                            }
                        startLaneEngines(laneEngines) {
                            startTunnel(config, socksPort, startKind)
                        }
                    }
                }
            }
            command == VpnManager.CMD_START_BLOCKLIST -> startBlocklistOnly()
            command == VpnManager.CMD_STOP_BLOCKLIST -> {
                suppressBlocklistResume = true
                if (blocklistOnly) {
                    userStop = true
                    stopEverything()
                } else {
                    stopForeground(Service.STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
            }
            command == VpnManager.CMD_STOP -> { userStop = true; stopEverything() }

            command == VpnManager.CMD_START_ACTIVE -> startActiveProfile(allowProxyOnly = true)

            intent?.action == VpnService.SERVICE_INTERFACE -> startActiveProfile(allowProxyOnly = false)

            intent == null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && isAlwaysOn ->
                startActiveProfile(allowProxyOnly = false)
            else -> stopEverything()
        }
        return START_STICKY
    }

    /**
     * Browser dialer applies to the Xray engine with ws/xhttp transport only.
     * The mode is read from the active profile and handed to XrayController,
     * which arms/starts/stops the dialer around every core start/stop.
     */
    private fun refreshBrowserDialerMode(
        profile: dev.cluvex.zedsecure.domain.config.VpnProfile? = runCatching {
            (application as dev.cluvex.zedsecure.ZedSecureApp).container
                .configRepository.activeProfile()
        }.getOrNull(),
    ) {
        val transport = profile?.linkServer?.transport
        val mode = if (transport?.network in setOf("ws", "xhttp")) {
            dev.cluvex.zedsecure.core.dialer.BrowserDialerManager.Mode.from(
                transport?.browserDialerMode,
            )
        } else {
            null
        }
        dev.cluvex.zedsecure.core.dialer.BrowserDialerManager.requestedMode = mode
        if (mode != null) Log.i(TAG, "browser dialer requested mode=${mode.value}")
    }

    private fun startActiveProfile(allowProxyOnly: Boolean) {
        val state = VpnManager.status.value.state
        if (state.isActive || state.isTransitioning) {
            startInForeground(if (connected) connectedNotification(0, 0, 0, 0) else connectingNotification())
            return
        }
        if (Ikev2Controller.isActive) Ikev2Controller.stop(this)
        stopBlocklistForHandoff()
        resetSessionState()
        val container = (application as dev.cluvex.zedsecure.ZedSecureApp).container
        val activeProfile = container.configRepository.activeProfile()
        refreshBrowserDialerMode(activeProfile)
        remark = activeProfile?.name.orEmpty()
        kind = VpnManager.KIND_XRAY
        engineName = activeProfile?.engineLabel ?: dev.cluvex.zedsecure.domain.config.VpnProfile.ENGINE_XRAY
        proxyOnly = false
        stage = VpnNotifications.Stage.Preparing
        val mark = stopRequests.get()
        startMark = mark

        startInForeground(connectingNotification())
        scope.launch {
            val plan = StartPlanner(this@ZedVpnService).planActive(allowProxyOnly)
            if (stopRequests.get() != mark) return@launch
            when (plan) {
                is StartPlanner.Plan.Start -> {
                    if (!plan.proxyOnly && runCatching { prepare(this@ZedVpnService) != null }.getOrDefault(true)) {
                        VpnManager.onError(getString(R.string.vpn_permission_denied))
                        stopEverything()
                        return@launch
                    }
                    VpnManager.onStarting(plan.remark)
                    remark = plan.remark
                    kind = plan.kind
                    engineName = plan.engine
                    proxyOnly = plan.proxyOnly
                    perAppLanes = plan.perAppLanes
                    startLaneEngines(plan.laneEngines) {
                        startTunnel(plan.configJson, plan.socksPort, plan.kind)
                    }
                }
                is StartPlanner.Plan.Ikev2 -> {
                    VpnManager.onError(getString(R.string.engine_ikev2_needs_app))
                    stopEverything()
                }
                is StartPlanner.Plan.Failure -> {
                    VpnManager.onError(plan.message)
                    stopEverything()
                }
            }
        }
    }

    /** Domain/IP kill switch lists from settings (empty = off). */
    private fun killSwitchLists(settings: AppSettings) =
        if (!settings.domainKillSwitchEnabled) {
            dev.cluvex.zedsecure.domain.config.DomainKillSwitch.Lists()
        } else {
            dev.cluvex.zedsecure.domain.config.DomainKillSwitch.listsOf(
                settings.domainKillSwitchDomains,
                settings.domainKillSwitchIps,
            )
        }

    /**
     * Blocklist-only mode: main VPN off, a local TUN rejects the
     * listed domains/IPs and sends the rest direct. Android allows
     * one VPN interface, so this never runs beside the main tunnel:
     * starting the main VPN hands off (stopBlocklistForHandoff) and
     * the list is merged into main routing instead. VpnManager is
     * deliberately NOT marked connected — this is not the VPN.
     */
    private fun startBlocklistOnly() {
        val settings = SettingsRepository(this).settings.value
        val lists = killSwitchLists(settings)
        if (lists.isEmpty) {
            LogBus.append("I/KillSwitch: blocklist-only not started (disabled or empty list)")
            stopForeground(Service.STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }
        if (connected) {
            LogBus.append(
                "I/KillSwitch: main VPN already up; blocklist is merged into its routing, " +
                    "no second TUN (Android allows one VPN interface)",
            )
            return
        }
        if (blocklistOnly) {
            // List edited while running: restart with the new list.
            LogBus.append("I/KillSwitch: restarting blocklist TUN with updated list")
            blocklistOnly = false
            runCatching { singBox?.stop() }
            singBox = null
            val held = tun
            tun = null
            runCatching { held?.close() }
        }
        if (runCatching { prepare(this) != null }.getOrDefault(true)) {
            LogBus.append(
                "E/KillSwitch: VPN permission not granted yet; open the app and allow " +
                    "the VPN permission once, then the blocklist can run",
            )
            stopForeground(Service.STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }
        suppressBlocklistResume = false
        blocklistOnly = true
        remark = getString(R.string.domain_kill_switch)
        engineName = "Blocklist"
        kind = VpnManager.KIND_XRAY
        val engine = SingBoxEngine(
            service = this, session = remark, settings = settings,
            onLog = { LogBus.append(it) },
            onStopped = { reason ->
                if (blocklistOnly) {
                    LogBus.append("W/KillSwitch: blocklist TUN stopped: ${reason ?: "core stopped"}")
                    blocklistOnly = false
                    suppressBlocklistResume = true
                    stopEverything()
                }
            },
        )
        singBox = engine
        singBoxLastUp = 0L
        singBoxLastDown = 0L
        val config = dev.cluvex.zedsecure.domain.config.DomainKillSwitch
            .blocklistOnlyConfig(lists, ipv6 = settings.enableIpv6)
        LogBus.append(
            "I/KillSwitch: blocklist-only TUN up, domains=${lists.domains.size} " +
                "ips=${lists.ips.size}, rest direct",
        )
        scope.launch(kotlinx.coroutines.Dispatchers.IO) {
            try {
                engine.start(config)
            } catch (e: Exception) {
                Log.e(TAG, "blocklist-only front failed", e)
                LogBus.append("E/KillSwitch: blocklist TUN failed to start: ${e.message}")
                blocklistOnly = false
                suppressBlocklistResume = true
                stopEverything()
            }
        }
    }

    /** Main VPN is starting: the blocklist TUN must yield the single
     *  VPN interface. The list itself is merged into main routing
     *  via BuildOptions/sing-box merge, so blocking never lapses
     *  into a fake state — only the carrier changes. */
    private fun stopBlocklistForHandoff() {
        if (!blocklistOnly) return
        LogBus.append(
            "I/KillSwitch: handing off blocklist TUN to the main VPN " +
                "(list merged into main routing)",
        )
        blocklistOnly = false
        runCatching { singBox?.stop() }
        singBox = null
        val held = tun
        tun = null
        runCatching { held?.close() }
    }

    /** After the main VPN stops (or fails), resume blocklist-only
     *  mode when the feature is on. Never when the user explicitly
     *  stopped the blocklist itself. */
    /** True when blocklist-only mode should (re)start once the main
     *  VPN is fully down. Teardown checks this too, so the service
     *  is not destroyed before the resume runs. */
    private fun blocklistResumePending(): Boolean {
        if (suppressBlocklistResume || blocklistOnly || connected) return false
        val settings = SettingsRepository(this).settings.value
        return killSwitchLists(settings).isNotEmpty
    }

    private fun resumeBlocklistIfEnabled() {
        if (!blocklistResumePending()) return
        scope.launch {
            awaitTeardown()
            if (suppressBlocklistResume || blocklistOnly || connected) return@launch
            if (VpnManager.status.value.state.isActive ||
                VpnManager.status.value.state.isTransitioning
            ) {
                return@launch
            }
            LogBus.append("I/KillSwitch: resuming blocklist-only TUN")
            startInForeground(connectingNotification())
            startBlocklistOnly()
        }
    }

    /**
     * CMD_START lane rebuild (see onStartCommand). Fail-closed: an
     * incompatible assignment, or a config whose lane inbounds do not
     * match the rebuilt lanes (stale plan, profile/assignments changed
     * between planning and starting), stops the start with a visible
     * error instead of running assigned apps on the main config.
     */
    private fun rebuildPerAppLanes(kind: String, configJson: String): Boolean {
        when (val lanePlan = StartPlanner(this).lanesForStart(kind)) {
            is StartPlanner.LanePlan.Failure -> {
                LogBus.append("E/PerApp: ${lanePlan.message}")
                VpnManager.onError(lanePlan.message)
                stopEverything()
                return false
            }
            is StartPlanner.LanePlan.Ok -> perAppLanes = lanePlan.lanes
        }
        // Lane inbounds are baked into the handed config only for
        // Xray-shaped mains (plain Xray, SNI/WStunnel wrappers,
        // cross-chain inner). Engine/sing-box mains get their lane
        // front built in this service, so there is nothing to match.
        val bakedKinds = setOf(
            VpnManager.KIND_XRAY, VpnManager.KIND_SNISPOOF,
            VpnManager.KIND_WSTUNNEL, VpnManager.KIND_CROSS_CHAIN,
        )
        if (perAppLanes.isNotEmpty() && kind in bakedKinds &&
            !configHasLaneInbounds(kind, configJson)
        ) {
            LogBus.append(
                "E/PerApp: config has no matching lane inbounds for " +
                    perAppLanes.joinToString { it.profileId + "@" + it.xrayPort } +
                    "; refusing to run assigned apps on the main config",
            )
            VpnManager.onError(getString(R.string.per_app_config_unresolvable))
            stopEverything()
            return false
        }
        if (perAppLanes.isNotEmpty()) {
            LogBus.append(
                "I/PerApp: lanes rebuilt on CMD_START: " +
                    perAppLanes.joinToString { it.profileId + "@" + it.xrayPort + "=" + it.packages.joinToString(",") },
            )
        }
        return true
    }

    private fun configHasLaneInbounds(kind: String, configJson: String): Boolean = runCatching {
        val root = JSONObject(configJson)
        val xray = when (kind) {
            VpnManager.KIND_SNISPOOF, VpnManager.KIND_WSTUNNEL ->
                root.optJSONObject("xray") ?: return@runCatching false
            VpnManager.KIND_CROSS_CHAIN -> {
                // Inner engine mains build their lane front in the
                // service; only an Xray inner carries baked inbounds.
                val innerKind = root.optString("innerKind")
                if (innerKind != VpnManager.KIND_XRAY) return@runCatching true
                runCatching { JSONObject(root.optString("inner")) }
                    .getOrNull() ?: return@runCatching false
            }
            else -> root
        }
        val inbounds = xray.optJSONArray("inbounds") ?: return@runCatching false
        val portsByTag = buildMap {
            for (i in 0 until inbounds.length()) {
                val inbound = inbounds.optJSONObject(i) ?: continue
                val tag = inbound.optString("tag")
                if (tag.isNotBlank()) put(tag, inbound.optInt("port", -1))
            }
        }
        perAppLanes.all { portsByTag[it.inboundTag] == it.xrayPort }
    }.getOrDefault(false)

    private fun startTunnel(rawConfigJson: String, socksPort: Int, kind: String) {
        awaitTeardown()
        if (sealed || stopRequests.get() != startMark) {
            LogBus.append("I/Disconnect came before the tunnel started; not starting it")
            VpnManager.onDisconnected(keepError = true)
            return
        }
        // Geo files on disk before any core starts (config was planned
        // after the same join in StartPlanner.plan; this covers a
        // config planned before seeding finished — the core still
        // loads geoip/geosite from the assets dir at runtime).
        StartPlanner(this).ensureGeoSeeded()
        val settings = SettingsRepository(this).settings.value
        killSwitchEnabled = settings.killSwitch
        userStop = false
        killSwitchActive = false
        connected = false
        showSpeed = settings.speedInNotification
        livePromotion = settings.liveNotification
        notifChip = settings.notifChip
        bentoCard = !settings.liveNotification && settings.notifStyle == dev.cluvex.zedsecure.domain.model.NotifStyle.Bento
        val iface = settings.vpnInterfaceAddress
        hevIpv4 = iface.ipv4Client
        hevIpv6 = if (settings.enableIpv6) iface.ipv6Client else null
        appGuard = if (proxyOnly) null else FlowGuard.forApps(this, settings)
        useZepTun = settings.useZepTun && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && appGuard == null
        if (settings.useZepTun && appGuard != null) {
            LogBus.append("I/tun split tunneling is on, so hev carries the tunnel: zeptun cannot check which app opened a connection")
        }
        localProxyPort = settings.effectiveLocalProxyPort
        hevLogLevel = settings.hevTunLogLevel.value
        hevRwTimeout = settings.hevTunRwTimeout
        // Begun before any front/lane config is built: secureXray
        // password-auths every loopback Xray inbound (lane inbounds
        // included) and the sing-box front presents these credentials
        // on its SOCKS outbounds. With lanes active auth is forced on
        // even if the local-proxy-auth setting is off — unauthenticated
        // lane inbounds would let any app dial another app's config.
        localAuth = if (!proxyOnly && (settings.localProxyAuth || perAppLanes.isNotEmpty())) {
            localAuth ?: dev.cluvex.zedsecure.domain.config.LocalProxyAuth.begin()
        } else {
            dev.cluvex.zedsecure.domain.config.LocalProxyAuth.end()
            null
        }

        // Net-merge: balancer up first (requestNetwork keeps Wi-Fi
        // + cellular up together), then the chosen config is
        // rewritten to dial through it. Toggle off = config string
        // untouched, byte-identical to before v18.
        val configJson = applyNetMerge(rawConfigJson, kind, settings)

        if (proxyOnly) {
            if (kind == VpnManager.KIND_XRAY) { startProxyOnly(configJson, socksPort); return }
            if (kind in StartPlanner.PROXY_ENGINES) { startEngineProxyOnly(configJson, settings); return }
            proxyOnly = false
        }

        if (kind == VpnManager.KIND_OPENCONNECT) { startOpenConnect(configJson, settings); return }

        if (kind == VpnManager.KIND_SINGBOX) { startSingBox(configJson, settings); return }

        // Per-app config routing: sing-box front owns the TUN and routes
        // by package_name into per-config Xray inbounds. Fail closed:
        // a front failure stops everything, never falls back to hev
        // (assigned apps would silently take the default config).
        if (perAppLanes.isNotEmpty() && kind == VpnManager.KIND_XRAY) {
            startXrayWithPerAppFront(configJson, socksPort, settings); return
        }

        val dnsInChain = kind == VpnManager.KIND_DNS_TUNNEL || kind == VpnManager.KIND_MASTERDNS ||
            (kind == VpnManager.KIND_CROSS_CHAIN && crossChainHasDnsTunnel(configJson))
        val tunMtu = if (dnsInChain) 1280
        else settings.vpnMtu.coerceIn(1000, 9000)

        val bypassLan = shouldBypassLan(settings, configJson, kind)

        val spoofBypassIp =
            if (kind == VpnManager.KIND_SNISPOOF) sniSpoofEdgeIp(configJson) else null

        sniSpoofEdge = spoofBypassIp
        // Engine/SNI/WStunnel/cross-chain main + per-app lanes: the
        // TUN is established here (fail-closed while the engine
        // handshakes) with the sing-box front's own addresses, and
        // the front later adopts this fd (SingBoxEngine providedTun).
        val perAppFrontTun = perAppLanes.isNotEmpty()
        val descriptor = try {
            Builder().apply {
                setSession(remark.ifBlank { "ZedSecure" })
                setMtu(tunMtu)

                if (perAppFrontTun) {
                    addAddress("172.19.0.1", 30)
                    addAddress("fdfe:dcba:9876::1", 126)
                    addRoute("0.0.0.0", 0)
                    addRoute("::", 0)
                    applyPerAppFrontAppRules(settings)
                } else {
                addAddress(iface.ipv4Router, 30)
                // IPv6 address + ::/0 capture ALWAYS, even with IPv6
                // off in settings: otherwise v6 traffic bypasses the
                // VPN entirely on a v6 network. With IPv6 off, hev/zep
                // get no v6 client address (hevIpv6 stays null), so
                // captured v6 is dropped in the stack — fail-closed,
                // v4 untouched.
                addAddress(iface.ipv6Router, 126)
                addLanAwareRoutes(bypassLan, settings.enableIpv6, excludeIp = spoofBypassIp)
                applyAppRules(settings)
                }

                // TUN DNS: Serverless/MITM Xray mains keep upstream
                // clean handling verbatim — the config's own DNS
                // servers (or the user's vpnDns when local DNS is
                // off) — because its own resolver/repack chain is
                // part of how it works and nothing hijacks port 53
                // for it any more. Every other main: always normal
                // Cloudflare (1.1.1.1 / 1.0.0.1) only. Adult
                // filtering is the routing rule, never DNS.
                val serverlessMain = kind == VpnManager.KIND_XRAY &&
                    dev.cluvex.zedsecure.domain.config.CustomConfig
                        .isMitmOrServerless(configJson)
                if (serverlessMain) {
                    LogBus.append(
                        "I/TunDns: stage=tun-dns upstream-own-dns (serverless/MITM main)",
                    )
                    val vpnDns = if (settings.localDnsEnabled) emptyList()
                    else vpnDnsServers(settings.vpnDns, settings.enableIpv6)
                    if (vpnDns.isNotEmpty()) {
                        vpnDns.forEach { runCatching { addDnsServer(it) } }
                    } else {
                        addDnsServersFrom(configJson)
                    }
                } else {
                    dev.cluvex.zedsecure.domain.config.AdultBlock.CLOUDFLARE_DNS_IPS
                        .forEach { runCatching { addDnsServer(it) } }
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) setMetered(false)
            }.establish()
        } catch (e: Exception) {
            Log.e(TAG, "establish failed", e)
            null
        }
        if (descriptor == null) {
            VpnManager.onError(getString(R.string.engine_no_interface))
            stopEverything()
            return
        }
        val held = tun
        tun = descriptor
        if (held != null && held !== descriptor) runCatching { held.close() }
        advance(VpnNotifications.Stage.Interface)

        VpnManager.setActiveKind(kind)

        when (kind) {
            VpnManager.KIND_PSIPHON -> startPsiphon(configJson, descriptor, tunMtu)
            VpnManager.KIND_DNS_TUNNEL -> startDnsTunnel(configJson, descriptor, tunMtu, settings)
            VpnManager.KIND_MASTERDNS -> startMasterDns(configJson, descriptor, tunMtu, settings)
            VpnManager.KIND_TOR -> startTor(settings, descriptor, tunMtu)
            VpnManager.KIND_SSH -> startSsh(configJson, descriptor, tunMtu, settings)
            VpnManager.KIND_SNISPOOF -> startSniSpoof(configJson, socksPort, descriptor, tunMtu)
            VpnManager.KIND_CROSS_CHAIN -> startCrossChain(configJson, descriptor, tunMtu, settings)
            VpnManager.KIND_AETHER -> startAether(configJson, descriptor, tunMtu)
            VpnManager.KIND_LANTERN -> startLantern(descriptor, tunMtu, lanternTagOf(configJson))
            VpnManager.KIND_GEPH -> startGeph(descriptor, tunMtu, configJson)
            VpnManager.KIND_FIREFOX -> startFirefox(descriptor, tunMtu, configJson)
            VpnManager.KIND_APPS_SCRIPT -> startAppsScript(descriptor, tunMtu, configJson)
            VpnManager.KIND_WSTUNNEL -> startWsTunnel(configJson, socksPort, descriptor, tunMtu)
            StartPlanner.KIND_RAKHSH -> startRakhsh(configJson, descriptor, tunMtu)
            else -> startXray(configJson, socksPort, descriptor, tunMtu)
        }
    }

    /**
     * Net-merge wiring: when the home toggle is on, start the
     * balancer (requestNetwork Wi-Fi+cellular+ethernet, loopback
     * SOCKS5) and rewrite the chosen config so its proxy
     * outbounds dial through it — per-connection weighted load
     * balancing, not bonding. Toggle off returns [configJson]
     * untouched. Engine mains that dial the physical network
     * themselves (Aether/Psiphon/Tor/SSH/Lantern/Geph/Firefox/
     * Apps Script/DNS-tunnel/MasterDNS/Rakhsh/OpenConnect) cannot
     * be steered this way; that is logged, never faked.
     */
    private fun applyNetMerge(configJson: String, kind: String, settings: AppSettings): String {
        if (!settings.netMergeEnabled) {
            NetMergeController.stop(this)
            return configJson
        }
        val wireable = kind in setOf(
            VpnManager.KIND_XRAY, VpnManager.KIND_SINGBOX,
            VpnManager.KIND_SNISPOOF, VpnManager.KIND_WSTUNNEL,
            VpnManager.KIND_CROSS_CHAIN,
        )
        if (!wireable) {
            LogBus.append(
                "W/NetMerge: stage=start kind=$kind dials the physical network itself and " +
                    "cannot be balanced; connecting unmerged (net-merge works with Xray/" +
                    "sing-box configs and Xray-carrier chains)",
            )
            NetMergeController.stop(this)
            return configJson
        }
        val port = NetMergeController.start(
            this,
            splitEvenly = settings.netMergeSplitEvenly,
            protect = { socket -> runCatching { protect(socket) }.getOrDefault(false) },
            protectUdp = { socket -> runCatching { protect(socket) }.getOrDefault(false) },
        )
        if (port <= 0) {
            LogBus.append("E/NetMerge: stage=start balancer failed; connecting unmerged")
            return configJson
        }
        val result = when (kind) {
            VpnManager.KIND_SINGBOX ->
                dev.cluvex.zedsecure.domain.config.NetMergeConfig.applySingBox(configJson, port)
            VpnManager.KIND_SNISPOOF, VpnManager.KIND_WSTUNNEL ->
                netMergeWrapper(configJson, port)
            VpnManager.KIND_CROSS_CHAIN -> netMergeCrossChain(configJson, port)
            else -> dev.cluvex.zedsecure.domain.config.NetMergeConfig.applyXray(configJson, port)
        }
        if (!result.wired) {
            LogBus.append(
                "W/NetMerge: stage=start no outbound could be steered kind=$kind " +
                    "skipped=${result.skipped.joinToString("; ")}; connecting unmerged",
            )
            NetMergeController.stop(this)
            return configJson
        }
        LogBus.append(
            "I/NetMerge: stage=start wired kind=$kind port=$port " +
                "outbounds=${result.applied.joinToString(",")} muxStripped=${result.muxStripped}" +
                if (result.skipped.isNotEmpty()) " skipped=${result.skipped.joinToString("; ")}" else "",
        )
        // Probe each merged network's public IP/ISP off-tunnel so
        // the connection sheet can show Wi-Fi vs mobile identity.
        NetMergeProbe.probeAsync(this)
        return result.json
    }

    /** SNI-spoof/WStunnel wrapper: rewrite the inner Xray config. */
    private fun netMergeWrapper(
        configJson: String,
        port: Int,
    ): dev.cluvex.zedsecure.domain.config.NetMergeConfig.Result {
        val wrapper = runCatching { JSONObject(configJson) }.getOrNull()
            ?: return dev.cluvex.zedsecure.domain.config.NetMergeConfig.Result(
                configJson, skipped = listOf("wrapper: not JSON"),
            )
        val xray = wrapper.optJSONObject("xray")
            ?: return dev.cluvex.zedsecure.domain.config.NetMergeConfig.Result(
                configJson, skipped = listOf("wrapper: no xray config"),
            )
        val inner = dev.cluvex.zedsecure.domain.config.NetMergeConfig.applyXray(xray.toString(), port)
        if (!inner.wired) return inner.copy(json = configJson)
        wrapper.put("xray", JSONObject(inner.json))
        return inner.copy(json = wrapper.toString())
    }

    /** Cross-chain: the OUTER carrier dials the physical network,
     *  so it is the one balanced; the inner rides the carrier. */
    private fun netMergeCrossChain(
        configJson: String,
        port: Int,
    ): dev.cluvex.zedsecure.domain.config.NetMergeConfig.Result {
        val wrapper = runCatching { JSONObject(configJson) }.getOrNull()
            ?: return dev.cluvex.zedsecure.domain.config.NetMergeConfig.Result(
                configJson, skipped = listOf("cross-chain: not JSON"),
            )
        val outerKind = wrapper.optString("outerKind")
        val outer = wrapper.optString("outer")
        val result = when (outerKind) {
            VpnManager.KIND_XRAY ->
                dev.cluvex.zedsecure.domain.config.NetMergeConfig.applyXray(outer, port)
            VpnManager.KIND_SINGBOX ->
                dev.cluvex.zedsecure.domain.config.NetMergeConfig.applySingBox(outer, port)
            else -> return dev.cluvex.zedsecure.domain.config.NetMergeConfig.Result(
                configJson,
                skipped = listOf("cross-chain outer kind=$outerKind dials physical itself"),
            )
        }
        if (!result.wired) return result.copy(json = configJson)
        wrapper.put("outer", result.json)
        return result.copy(json = wrapper.toString())
    }

    /** Mid-session core swaps (network-type/geo rebuilds) replan
     *  from scratch; re-apply the balancer so net-merge does not
     *  silently drop out of the swapped config. */
    private fun reapplyNetMergeXray(configJson: String): String {
        if (!NetMergeController.isRunning) return configJson
        val result = dev.cluvex.zedsecure.domain.config.NetMergeConfig
            .applyXray(configJson, NetMergeController.port)
        if (result.wired) {
            LogBus.append(
                "I/NetMerge: stage=start re-wired after core swap outbounds=${result.applied.joinToString(",")}",
            )
            return result.json
        }
        LogBus.append("W/NetMerge: stage=start core swap config could not be re-wired; balancer idle")
        return configJson
    }

    /** Upstream clean TUN-DNS helpers, restored for Serverless/MITM
     *  mains only (see the Builder block in startTunnel). */
    private fun vpnDnsServers(value: String, ipv6: Boolean): List<String> =
        value.split(',', ' ', '\n', ';')
            .map { it.trim() }
            .filter { it.isNotEmpty() && XrayJsonBuilder.isIpLiteral(it) }
            .filter { ipv6 || !it.contains(':') }
            .distinct()

    private fun VpnService.Builder.addDnsServersFrom(configJson: String) {
        var added = false
        runCatching {
            val dns = JSONObject(configJson).optJSONObject("dns") ?: return@runCatching
            val servers = dns.optJSONArray("servers") ?: return@runCatching
            for (i in 0 until servers.length()) {
                val entry = servers.opt(i)
                val addr = when (entry) {
                    is String -> entry
                    is JSONObject -> entry.optString("address").ifBlank { null }
                    else -> null
                }
                if (addr != null && !addr.startsWith("http")) {
                    runCatching { addDnsServer(addr); added = true }
                }
            }
        }
        if (!added) {
            runCatching { addDnsServer("1.1.1.1") }
            runCatching { addDnsServer("8.8.8.8") }
        }
    }

    private fun startWsTunnel(configJson: String, socksPort: Int, descriptor: ParcelFileDescriptor, tunMtu: Int) {
        scope.launch {
            val wrapper = runCatching { JSONObject(configJson) }.getOrNull()
            val xray = wrapper?.optJSONObject("xray")
            val wsJson = wrapper?.optJSONObject("ws")?.toString()
            val settings = wsJson?.let {
                runCatching {
                    kotlinx.serialization.json.Json.decodeFromString(
                        dev.cluvex.zedsecure.domain.config.WsTunnelProfile.serializer(), it,
                    )
                }.getOrNull()
            }
            if (xray == null || settings == null) {
                VpnManager.onError(getString(R.string.wstunnel_missing))
                stopEverything(); return@launch
            }
            val controller = WsTunnelController(this@ZedVpnService)
            wsTunnel = controller
            advance(VpnNotifications.Stage.Engine)
            val ready = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                controller.start(settings) && controller.awaitListening()
            }
            if (!ready) {
                VpnManager.onError(getString(R.string.wstunnel_failed))
                stopEverything(); return@launch
            }
            startXray(xray.toString(), socksPort, descriptor, tunMtu)
        }
    }

    private fun startSniSpoof(configJson: String, socksPort: Int, descriptor: ParcelFileDescriptor, tunMtu: Int) {
        scope.launch {
            try {
                val wrapper = JSONObject(configJson)
                val xray = wrapper.getJSONObject("xray")
                val sni = wrapper.getJSONObject("sni")
                val fakeSni = sni.optString("fakeSni")
                val cleanIp = sni.optString("cleanIp")

                if (!SniSpoofController.rootAvailable()) {
                    VpnManager.onError(getString(R.string.snispoof_needs_root))
                    stopEverything(); return@launch
                }

                val orig = readProxyOutbound(xray)
                if (orig == null) {
                    VpnManager.onError(getString(R.string.engine_snispoof_no_outbound))
                    stopEverything(); return@launch
                }
                val (realHost, realPort) = orig

                val connectIp = sniSpoofEdge ?: cleanIp.ifBlank {
                    runCatching { java.net.InetAddress.getByName(realHost).hostAddress }.getOrNull() ?: realHost
                }
                val listenPort = LocalPortPicker.pick(SNISPOOF_PORT)
                val controller = SniSpoofController(this@ZedVpnService, "$connectIp:$realPort", fakeSni, listenPort)
                sniSpoof = controller
                if (!controller.start()) {
                    VpnManager.onError(getString(R.string.snispoof_needs_root))
                    stopEverything(); return@launch
                }
                writeProxyOutbound(xray, "127.0.0.1", listenPort)

                val port = freePairFor(socksPort)
                if (!XrayController.start(ported(xray.toString(), port))) {
                    VpnManager.onError(coreStartError())
                    stopEverything(); return@launch
                }

                if (perAppLanes.isEmpty() &&
                    !bridge(descriptor, port, tunMtu, pipeline = true)
                ) return@launch

                if (!TunnelReadiness.verify(port, timeoutMs = 7_000, attempts = 4)) {
                    val reason = if ((sniSpoof?.ackTimeouts ?: 0) > 0) {
                        R.string.snispoof_no_ack
                    } else {
                        R.string.snispoof_no_traffic
                    }
                    VpnManager.onError(getString(reason))
                    stopEverything(); return@launch
                }
                if (perAppLanes.isNotEmpty()) {
                    startPerAppFront(
                        port,
                        SettingsRepository(this@ZedVpnService).settings.value,
                        descriptor,
                    )
                    return@launch
                }
                VpnManager.activeSocksPort = port
                finishConnected()
            } catch (e: Exception) {
                Log.e(TAG, "sni-spoof start failed", e)
                VpnManager.onError(engineFailed(R.string.engine_failed_snispoof, e.message))
                stopEverything()
            }
        }
    }

    private fun readProxyOutbound(xray: JSONObject): Pair<String, Int>? {
        val ob = proxyOutbound(xray) ?: return null
        val settings = ob.optJSONObject("settings") ?: return null
        val node = settings.optJSONArray("vnext")?.optJSONObject(0)
            ?: settings.optJSONArray("servers")?.optJSONObject(0) ?: settings
        val host = node.optString("address").ifBlank { return null }
        val port = node.optInt("port", 0).takeIf { it > 0 } ?: return null
        return host to port
    }

    private fun writeProxyOutbound(xray: JSONObject, host: String, port: Int) {
        val ob = proxyOutbound(xray) ?: return
        val settings = ob.optJSONObject("settings") ?: return
        val node = settings.optJSONArray("vnext")?.optJSONObject(0)
            ?: settings.optJSONArray("servers")?.optJSONObject(0) ?: settings
        node.put("address", host); node.put("port", port)
    }

    private fun proxyOutbound(xray: JSONObject): JSONObject? {
        val arr = xray.optJSONArray("outbounds") ?: return null
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            if (o.optString("tag") == "proxy") return o
        }
        return arr.optJSONObject(0)
    }

    private fun startSsh(
        configJson: String,
        descriptor: ParcelFileDescriptor?,
        tunMtu: Int,
        appSettings: AppSettings,
    ) {
        val sshProfile = try {
            kotlinx.serialization.json.Json.decodeFromString(
                dev.cluvex.zedsecure.domain.config.SshProfile.serializer(), configJson,
            )
        } catch (e: Exception) {
            Log.e(TAG, "bad SSH config", e)
            VpnManager.onError(getString(R.string.engine_invalid_config_ssh))
            stopEverything(); return
        }
        scope.launch {
            val controller = SshController(
                profile = sshProfile,
                cipher = appSettings.sshCipher,
                compression = appSettings.sshCompression,
                listenPort = LocalPorts.SSH,
                maxListenPort = LocalPorts.SSH_MAX,
            )
            ssh = controller
            val port = controller.start()
            if (port < 0) {
                VpnManager.onError(engineFailed(R.string.engine_failed_ssh, controller.lastError))
                stopEverything(); return@launch
            }
            bridgeEngine(descriptor, port, tunMtu)
        }
    }

    private fun startTor(
        settings: AppSettings,
        descriptor: ParcelFileDescriptor?,
        tunMtu: Int,
        preferredPort: Int = 0,
    ) {
        val bridged = java.util.concurrent.atomic.AtomicBoolean(false)
        val torPort = if (preferredPort > 0) preferredPort else LocalPortPicker.pick(LocalPorts.TOR_SOCKS)
        val controller = dev.cluvex.zedsecure.core.tor.TorController(
            context = this,
            settings = settings,
            onBootstrapped = {
                if (bridged.compareAndSet(false, true)) bridgeEngine(descriptor, torPort, tunMtu, onion = true)
            },
            onProgress = { pct -> LogBus.append("I/Tor bootstrap $pct%") },
            onStopped = { reason ->
                onTunnelFailed(reason)
            },
            socksPort = torPort,
        )
        tor = controller
        if (!controller.start()) stopEverything() else armTorBootstrapDeadline(bridged)
    }

    private fun startDnsTunnel(
        configJson: String,
        descriptor: ParcelFileDescriptor?,
        tunMtu: Int,
        appSettings: AppSettings,
    ) {
        val dnsProfile = try {
            kotlinx.serialization.json.Json.decodeFromString(
                dev.cluvex.zedsecure.domain.config.DnsTunnelProfile.serializer(), configJson,
            )
        } catch (e: Exception) {
            Log.e(TAG, "bad DNS-tunnel config", e)
            VpnManager.onError(getString(R.string.engine_invalid_config_dnstunnel))
            stopEverything(); return
        }
        val controller = DnsTunnelController(
            dnsProfile,
            listenPort = LocalPorts.DNS_TUNNEL,
            maxListenPort = LocalPorts.DNS_TUNNEL_MAX,
            // Process cores (soar/cottendns/slipstream/noizdns) exec
            // from nativeLibraryDir and keep generated configs under
            // filesDir/dnscore; dnstt/vaydns ignore both (zeddns AAR).
            nativeLibDir = java.io.File(applicationInfo.nativeLibraryDir),
            workDir = java.io.File(filesDir, "dnscore"),
            onEncryptionMethodProven = { method ->
                persistDnsTunnelMethod(dnsProfile, method)
            },
        )
        dnsTunnel = controller
        val port = controller.start()
        if (port < 0) {
            VpnManager.onError(engineFailed(R.string.engine_failed_dnstunnel, controller.lastError))
            stopEverything(); return
        }

        val upstreamPort = if (dnsProfile.sshEnabled && dnsProfile.sshHost.isNotBlank()) {
            val sshProfile = dev.cluvex.zedsecure.domain.config.SshProfile(
                host = dnsProfile.sshHost,
                port = dnsProfile.sshPort,
                username = dnsProfile.sshUsername,
                authType = dnsProfile.sshAuthType,
                password = dnsProfile.sshPassword,
                privateKey = dnsProfile.sshPrivateKey,
                keyPassphrase = dnsProfile.sshKeyPassphrase,
                hostKey = dnsProfile.sshHostKey,
            )
            val sshController = SshController(
                profile = sshProfile,
                cipher = appSettings.sshCipher,
                compression = appSettings.sshCompression,
                listenPort = LocalPorts.SSH_OVER_DNS,
                maxListenPort = LocalPorts.SSH_OVER_DNS_MAX,
                proxySocksHost = "127.0.0.1",
                proxySocksPort = port,
                proxySocksUser = dnsProfile.socksUser,
                proxySocksPass = dnsProfile.socksPass,
                through = dnsProfile.domain,
            )
            ssh = sshController
            val sshPort = sshController.start()
            if (sshPort < 0) {
                VpnManager.onError(engineFailed(R.string.engine_failed_ssh_over_dns, sshController.lastError))
                stopEverything(); return
            }
            Log.i(TAG, "DNS+SSH: SSH SOCKS on $sshPort (via DNS tunnel $port)")
            sshPort
        } else {
            port
        }

        bridgeEngine(descriptor, upstreamPort, tunMtu, unreachable = R.string.dns_tunnel_unreachable)
    }

    private fun startMasterDns(
        configJson: String,
        descriptor: ParcelFileDescriptor?,
        tunMtu: Int,
        appSettings: AppSettings,
    ) {
        val profile = try {
            kotlinx.serialization.json.Json.decodeFromString(
                dev.cluvex.zedsecure.domain.config.MasterDnsProfile.serializer(), configJson,
            )
        } catch (e: Exception) {
            Log.e(TAG, "bad MasterDNS config", e)
            VpnManager.onError(getString(R.string.engine_invalid_config_masterdns))
            stopEverything(); return
        }

        // Resolvers are per-config, stored on the profile itself.
        val effective = profile
        val controller = MasterDnsController(
            effective, filesDir,
            listenPort = LocalPorts.MASTER_DNS,
            maxListenPort = LocalPorts.MASTER_DNS_MAX,
            onEncryptionMethodProven = { method ->
                persistMasterDnsMethod(profile, method)
            },
        )
        masterDns = controller
        val port = controller.startWithAutoMethod(
            MASTERDNS_IDLE_TIMEOUT_MS, MASTERDNS_MAX_WAIT_MS,
        )
        if (port < 0) {
            if (controller.stopped) return
            VpnManager.onError(masterDnsError(controller))
            stopEverything(); return
        }
        bridgeEngine(descriptor, port, tunMtu)
    }

    /** Auto-try proved a different CottenDNS encryption method:
     *  save it on the matching stored profile so the next connect
     *  uses it directly. */
    private fun persistDnsTunnelMethod(
        profile: dev.cluvex.zedsecure.domain.config.DnsTunnelProfile,
        method: Int,
    ) {
        runCatching {
            val repo = (application as dev.cluvex.zedsecure.ZedSecureApp).container.configRepository
            val match = repo.profiles.value.firstOrNull { candidate ->
                val s = candidate.dnsTunnelSettings()
                s != null && s.engine == profile.engine && s.domain == profile.domain
            } ?: return
            repo.addDnsTunnel(
                match.dnsTunnelSettings()!!.copy(encryptionMethod = method),
                match.name,
                match.id,
            )
            Log.i(TAG, "persisted cottendns encryption-method $method on profile ${match.name}")
        }
    }

    private fun persistMasterDnsMethod(
        profile: dev.cluvex.zedsecure.domain.config.MasterDnsProfile,
        method: Int,
    ) {
        runCatching {
            val repo = (application as dev.cluvex.zedsecure.ZedSecureApp).container.configRepository
            val match = repo.profiles.value.firstOrNull { candidate ->
                val s = candidate.masterDnsSettings()
                s != null && s.domains == profile.domains
            } ?: return
            repo.addMasterDns(
                match.masterDnsSettings()!!.copy(encryptionMethod = method),
                match.name,
                match.id,
            )
            Log.i(TAG, "persisted masterdns encryption-method $method on profile ${match.name}")
        }
    }

    private fun masterDnsError(c: MasterDnsController): String = when (val f = c.failure) {
        is MasterDnsController.Failure.NoUsableResolver ->
            getString(R.string.masterdns_no_resolver, f.tried)
        is MasterDnsController.Failure.SessionRefused ->
            getString(R.string.masterdns_session_refused, f.usable, f.reason.ifBlank { "—" })
        is MasterDnsController.Failure.Stalled ->
            getString(R.string.masterdns_stalled, f.checked, f.total, f.usable)
        is MasterDnsController.Failure.Other ->
            getString(R.string.masterdns_failed_reason, f.reason.take(200))
        null -> getString(R.string.masterdns_failed)
    }

    private fun startOpenConnect(configJson: String, appSettings: AppSettings) {
        if (killSwitchLists(appSettings).isNotEmpty) {
            // Honest limit: OpenConnect is system-VPN-only with no
            // routing layer we can merge into. Never fake it.
            LogBus.append(
                "W/KillSwitch: domain/IP blocklist cannot be merged into an " +
                    "OpenConnect main; it resumes when the VPN stops",
            )
        }
        VpnManager.setActiveKind(kind)
        val profile = try {
            kotlinx.serialization.json.Json.decodeFromString(
                dev.cluvex.zedsecure.domain.config.OpenConnectProfile.serializer(), configJson,
            )
        } catch (e: Exception) {
            Log.e(TAG, "bad OpenConnect config", e)
            VpnManager.onError(getString(R.string.engine_invalid_config_openconnect))
            stopEverything(); return
        }
        val controller = OpenConnectController(
            service = this,
            profile = profile,
            filesDir = filesDir,
            onLog = { level, msg -> Log.println(if (level <= 0) Log.ERROR else Log.INFO, "OpenConnect", msg) },

            configureBuilder = { b -> b.applyAppRules(appSettings, selfInTunnel = true) },

            fallbackDns = appSettings.vpnDns.split(',', ' ').map { it.trim() }.filter { it.isNotEmpty() },
            onUp = { finishConnected() },
            onDown = { reason -> onTunnelFailed(reason) },
        )
        openConnect = controller
        if (!controller.start()) stopEverything()
    }

    private fun startSingBox(configJson: String, appSettings: AppSettings) {
        VpnManager.setActiveKind(kind)
        advance(VpnNotifications.Stage.Engine)
        val engine = SingBoxEngine(
            service = this,
            session = remark,
            settings = appSettings,
            onLog = { LogBus.append(it) },
            onStopped = { reason -> onTunnelFailed(reason) },
        )
        singBox = engine
        singBoxLastUp = 0L
        singBoxLastDown = 0L
        // Sing-box main + per-app lanes: lane rules/outbounds merge
        // into the main config; a lane-only Xray front beside it
        // serves the lane inbounds, its default/dns egress dialing
        // the main config's local SOCKS (with localAuth, which
        // secureSingBox puts on that inbound).
        var mergedJson = configJson
        if (perAppLanes.isNotEmpty()) {
            val localPort = dev.cluvex.zedsecure.domain.config.SingBoxConfigs
                .localPortOf(configJson)
            if (localPort == null) {
                LogBus.append("E/PerApp: sing-box main has no local SOCKS inbound for the lane front")
                VpnManager.onError(getString(R.string.per_app_front_failed))
                stopEverything(); return
            }
            val laneFront = runCatching {
                StartPlanner(this).engineFront(
                    localPort, udp = true, lanes = perAppLanes,
                    authUser = localAuth?.user.orEmpty(),
                    authPass = localAuth?.pass.orEmpty(),
                )
            }.onFailure { Log.e(TAG, "lane front could not be built", it) }.getOrNull()
            val laneFrontPort = freePairFor(localProxyPort)
            if (laneFront != null && !verifyLaneInbounds(laneFront, "singbox-lane-front")) return
            if (laneFront == null || !FrontCore.start(this, ported(laneFront, laneFrontPort))) {
                VpnManager.onError(coreStartError(FrontCore.lastError))
                stopEverything(); return
            }
            mergedJson = dev.cluvex.zedsecure.domain.config.PerAppFront
                .mergeIntoSingBoxMain(configJson, perAppLanes, auth = localAuth)
            LogBus.append(
                "I/PerApp: sing-box main with lanes=" +
                    perAppLanes.joinToString { it.profileId + "@" + it.xrayPort },
            )
        }
        mergedJson = dev.cluvex.zedsecure.domain.config.DomainKillSwitch
            .mergeIntoSingBox(mergedJson, killSwitchLists(appSettings))
        val securedJson = localAuth?.let { dev.cluvex.zedsecure.domain.config.LocalProxyAuth.secureSingBox(mergedJson, it) } ?: mergedJson
        // A Serverless lane keeps its own DNS: no hijack-dns and
        // no cloudflare-dns DoH in the final sing-box JSON (that
        // dial died EOF 1.1.1.1:443); other sing-box mains keep
        // hijack + Cloudflare resolver exactly as before.
        val hijackDns = perAppLanes.none { it.serverless }
        if (!hijackDns) {
            LogBus.append(
                "I/PerAppDns: stage=serverless-lane singbox-main hijack-dns=off doh=off",
            )
        }
        scope.launch(kotlinx.coroutines.Dispatchers.IO) {
            try {
                engine.start(securedJson, hijackDns = hijackDns)
            } catch (e: Exception) {
                Log.e(TAG, "sing-box failed to start", e)
                VpnManager.onError(engineFailed(R.string.engine_singbox_failed, e.message))
                stopEverything()
                return@launch
            }
            VpnManager.activeSocksPort = dev.cluvex.zedsecure.domain.config.SingBoxConfigs.localPortOf(configJson)
            advance(VpnNotifications.Stage.Tunnel)
            finishConnected()
        }
    }

    private fun engineFailed(res: Int, reason: String?): String =
        reason?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { getString(R.string.engine_failed_with_reason, getString(res), it.take(240)) }
            ?: getString(res)

    private fun coreStartError(error: String? = XrayController.lastError): String {
        val raw = error ?: return getString(R.string.core_start_failed)

        Regex("failed to (?:check|load) code ([^ ]+) from ([^ :]+)").find(raw)?.let { m ->
            return getString(R.string.core_geo_code_missing, m.groupValues[1], m.groupValues[2])
        }

        Regex("failed to open (geoip[^ :]*\\.dat|geosite[^ :]*\\.dat)").find(raw)?.let { m ->
            return getString(R.string.core_geo_file_missing, m.groupValues[1])
        }
        return getString(R.string.core_start_failed_reason, raw.take(240))
    }

    private fun startEngineProxyOnly(configJson: String, settings: AppSettings) {
        killSwitchEnabled = false
        VpnManager.setActiveKind(kind)
        val dns = kind == VpnManager.KIND_DNS_TUNNEL || kind == VpnManager.KIND_MASTERDNS
        val mtu = if (dns) 1280 else settings.vpnMtu.coerceIn(1000, 9000)
        when (kind) {
            VpnManager.KIND_PSIPHON -> startPsiphon(configJson, null, mtu)
            VpnManager.KIND_DNS_TUNNEL -> startDnsTunnel(configJson, null, mtu, settings)
            VpnManager.KIND_MASTERDNS -> startMasterDns(configJson, null, mtu, settings)
            VpnManager.KIND_TOR -> startTor(settings, null, mtu)
            VpnManager.KIND_SSH -> startSsh(configJson, null, mtu, settings)
            VpnManager.KIND_AETHER -> startAether(configJson, null, mtu)
            VpnManager.KIND_LANTERN -> startLantern(null, mtu, lanternTagOf(configJson))
            VpnManager.KIND_GEPH -> startGeph(null, mtu, configJson)
            VpnManager.KIND_FIREFOX -> startFirefox(null, mtu, configJson)
            VpnManager.KIND_APPS_SCRIPT -> startAppsScript(null, mtu, configJson)
            StartPlanner.KIND_RAKHSH -> startRakhsh(configJson, null, mtu)
        }
    }

    private fun startProxyOnly(configJson: String, socksPort: Int) {
        killSwitchEnabled = false
        VpnManager.setActiveKind(kind)
        advance(VpnNotifications.Stage.Engine)
        if (!XrayController.start(ported(configJson, socksPort))) {
            VpnManager.onError(coreStartError())
            stopEverything()
            return
        }
        onXrayStarted()
        VpnManager.activeSocksPort = socksPort
        finishConnected()
    }

    private fun startXray(configJson: String, preferredPort: Int, descriptor: ParcelFileDescriptor, tunMtu: Int) {
        if (perAppLanes.isNotEmpty()) {
            startXrayWithPerAppFront(
                configJson, preferredPort,
                SettingsRepository(this).settings.value, descriptor,
            )
            return
        }
        val socksPort = freePairFor(preferredPort)
        LogBus.append("I/XrayMain: starting core kind=$kind lanes=${perAppLanes.size} bytes=${configJson.length}")
        if (!XrayController.start(ported(configJson, socksPort))) {
            LogBus.append("E/XrayMain: core start FAILED kind=$kind: ${XrayController.lastError?.take(300)}")
            VpnManager.onError(coreStartError())
            stopEverything()
            return
        }
        LogBus.append("I/XrayMain: core started kind=$kind socksPort=$socksPort")
        onXrayStarted()

        if (!bridge(descriptor, socksPort, tunMtu, pipeline = true)) return
        VpnManager.activeSocksPort = socksPort
        finishConnected()
    }

    /**
     * Fail closed before a core/front starts when a per-app lane
     * inbound is missing from the final Xray JSON: the sing-box
     * front would route that app at a dead SOCKS port (raw/
     * serverless lanes b1492/8aa8 in the A54 log). Returns true
     * when every lane inbound is present at its exact port (or
     * there are no lanes).
     */
    private fun verifyLaneInbounds(configJson: String, where: String): Boolean {
        if (perAppLanes.isEmpty()) return true
        if (configHasLaneInbounds(VpnManager.KIND_XRAY, configJson)) {
            LogBus.append(
                "I/PerApp: lane inbounds verified in $where: " +
                    perAppLanes.joinToString {
                        it.profileId + "=" + it.inboundTag + "@" + it.xrayPort +
                            if (it.rawInjected) "(raw-injected)" else ""
                    },
            )
            return true
        }
        LogBus.append(
            "E/PerApp: lane inbound missing in $where for " +
                perAppLanes.joinToString { it.profileId + "@" + it.xrayPort } +
                "; refusing to route assigned apps at a dead SOCKS port",
        )
        VpnManager.onError(getString(R.string.per_app_config_unresolvable))
        stopEverything()
        return false
    }

    private fun startXrayWithPerAppFront(
        configJson: String,
        preferredPort: Int,
        settings: AppSettings,
        descriptor: ParcelFileDescriptor? = null,
    ) {
        if (!verifyLaneInbounds(configJson, "xray-main")) return
        val socksPort = freePairFor(preferredPort)
        LogBus.append("I/XrayMain: starting core with per-app front kind=$kind lanes=${perAppLanes.size} bytes=${configJson.length}")
        if (!XrayController.start(ported(configJson, socksPort))) {
            LogBus.append("E/XrayMain: core start FAILED kind=$kind: ${XrayController.lastError?.take(300)}")
            VpnManager.onError(coreStartError()); stopEverything(); return
        }
        LogBus.append("I/XrayMain: core started kind=$kind socksPort=$socksPort")
        onXrayStarted()
        VpnManager.setActiveKind(kind)
        advance(VpnNotifications.Stage.Engine)
        // Raw MITM/Serverless main + lanes: the front default
        // route dials this core's main inbound at socksPort and
        // browser DNS must stay the config's OWN resolver (the
        // no-lanes TUN used exactly these servers); substituting
        // 1.1.1.1 in the front killed browser DNS with lanes set.
        val ownDns = if (dev.cluvex.zedsecure.domain.config.CustomConfig
                .isMitmOrServerless(configJson)
        ) ownPlainDnsServers(configJson) else emptyList()
        if (ownDns.isNotEmpty()) {
            LogBus.append(
                "I/PerApp: raw main own DNS kept in front dns=$ownDns " +
                    "defaultInbound@$socksPort hijack=off",
            )
        }
        startPerAppFront(socksPort, settings, descriptor, dnsServers = ownDns)
    }

    /** Plain IP DNS servers from a raw config's own dns block
     *  (same extraction the no-lanes TUN DNS used); DoH URLs and
     *  hostnames are skipped — the front needs a TUN DNS address. */
    private fun ownPlainDnsServers(configJson: String): List<String> {
        val servers = mutableListOf<String>()
        runCatching {
            val dns = JSONObject(configJson).optJSONObject("dns") ?: return@runCatching
            val entries = dns.optJSONArray("servers") ?: return@runCatching
            for (i in 0 until entries.length()) {
                val entry = entries.opt(i)
                val addr = when (entry) {
                    is String -> entry
                    is JSONObject -> entry.optString("address").ifBlank { null }
                    else -> null
                } ?: continue
                val bare = addr.trim()
                    .removePrefix("udp://").removePrefix("tcp://")
                    .substringBefore('/')
                val host = when {
                    bare.startsWith("[") -> bare.substringAfter('[').substringBefore(']')
                    bare.count { it == ':' } == 1 -> bare.substringBefore(':')
                    else -> bare
                }
                if (XrayJsonBuilder.isIpLiteral(host) && host !in servers) {
                    servers += host
                }
            }
        }
        return servers
    }

    /**
     * Sing-box TUN front for per-app lanes: default -> [defaultPort]
     * (main Xray inbound, or engine-front inbound dialing the main
     * engine), assigned packages -> their lane inbounds on that same
     * Xray config. [descriptor] is the TUN established in
     * startTunnel for engine mains; null lets sing-box establish it
     * (plain Xray main). Fail-closed: a front failure stops
     * everything, never falls back to hev/main-only routing.
     */
    private fun startPerAppFront(
        defaultPort: Int,
        settings: AppSettings,
        descriptor: ParcelFileDescriptor?,
        dnsServers: List<String> = emptyList(),
    ) {
        val engine = SingBoxEngine(
            service = this, session = remark, settings = settings,
            onLog = { LogBus.append(it) },
            onStopped = { reason -> onTunnelFailed(reason) },
            providedTun = descriptor,
        )
        singBox = engine; singBoxLastUp = 0L; singBoxLastDown = 0L
        // localAuth was begun in startTunnel before this front (and
        // the lane inbounds it dials) were built; present it on every
        // front SOCKS outbound, default and lanes alike.
        val frontJson = dev.cluvex.zedsecure.domain.config.DomainKillSwitch.mergeIntoSingBox(
            dev.cluvex.zedsecure.domain.config.PerAppFront.build(
                perAppLanes, defaultPort, ipv6 = settings.enableIpv6, auth = localAuth,
                dnsServers = dnsServers,
                mhr = mainMhrProfile?.let {
                    dev.cluvex.zedsecure.domain.config.PerAppFront.MhrFront(
                        splitMode = it.appSplitMode,
                        splitPackages = it.appSplitPackages,
                        blockQuic = it.blockQuic,
                        blockStunTurn = it.blockStunTurn,
                        blockDoh = it.blockDoh,
                        bypassDoh = it.bypassDoh,
                    )
                },
            ),
            killSwitchLists(settings),
        )
        LogBus.append(
            "I/PerApp: front up mainKind=$kind default=$defaultPort lanes=" +
                perAppLanes.joinToString {
                    it.profileId + "@" + it.xrayPort + "=" + it.packages.joinToString(",")
                },
        )
        scope.launch(kotlinx.coroutines.Dispatchers.IO) {
            try {
                engine.start(frontJson, hijackDns = false)
            } catch (e: Exception) {
                Log.e(TAG, "per-app front failed", e)
                VpnManager.onError(engineFailed(R.string.per_app_front_failed, e.message))
                stopEverything(); return@launch
            }
            VpnManager.activeSocksPort = defaultPort
            advance(VpnNotifications.Stage.Tunnel)
            finishConnected()
        }
    }

    private fun ported(json: String, port: Int): String {
        val moved = XrayJsonBuilder.withLocalPorts(json, LocalPorts.XRAY_SOCKS, port)
        return localAuth?.let { dev.cluvex.zedsecure.domain.config.LocalProxyAuth.secureXray(moved, it, port) } ?: moved
    }

    private fun freePairFor(preferred: Int): Int {
        val deadline = System.currentTimeMillis() + PORT_WAIT_MS
        while (true) {
            if (LocalPortPicker.isFree(preferred) && LocalPortPicker.isFree(preferred + 1)) return preferred
            if (System.currentTimeMillis() >= deadline) break
            Thread.sleep(PORT_RETRY_MS)
        }
        return LocalPortPicker.pickPair(preferred + 2).also {
            LogBus.append("W/Engine port $preferred is taken by another app; using $it")
        }
    }

    private fun onXrayStarted() {
        autoSelectSession = AutoSelect.activate()
        if (!autoSelectSession) return
        LogBus.append("I/Auto-select: started over ${AutoSelect.session.value?.memberProfiles?.size ?: 0} servers")
        watchNetworkChanges()
    }

    private fun pollAutoSelect() {
        val events = AutoSelect.poll()
        val session = AutoSelect.session.value ?: return
        val container = (application as dev.cluvex.zedsecure.ZedSecureApp).container
        val selectedId = session.selectedProfileId ?: return
        container.configRepository.rememberAutoSelectPick(session.profileId, selectedId)
        val picked = container.configRepository.profile(selectedId) ?: return
        val label = getString(R.string.auto_notif_remark, picked.name)
        if (label != remark || picked.engineLabel != engineName) {
            remark = label
            engineName = picked.engineLabel
            VpnManager.onConnected(remark)
        }
        events.forEach { e ->
            val from = session.memberProfiles[e.from]?.let { container.configRepository.profile(it)?.name } ?: e.from
            val to = session.memberProfiles[e.to]?.let { container.configRepository.profile(it)?.name } ?: e.to
            LogBus.append("I/Auto-select: ${e.reason} $from -> $to")
        }
    }

    private fun watchNetworkChanges() {
        if (networkWatch != null) return
        val callback = object : android.net.ConnectivityManager.NetworkCallback() {
            private var current: android.net.Network? = null
            private var pending: Job? = null

            override fun onAvailable(network: android.net.Network) {
                val previous = current
                current = network

                if (previous == null || previous == network) return
                pending?.cancel()

                pending = scope.launch {
                    delay(NETWORK_SETTLE_MS)
                    LogBus.append("I/Auto-select: network changed, re-measuring every server")
                    AutoSelect.networkChanged()
                }
            }
        }
        UnderlyingNetwork.watch(this, callback)
            .onSuccess { networkWatch = callback }
            .onFailure { Log.w(TAG, "network watch unavailable", it) }
    }

    private fun stopAutoSelectSession() {
        networkWatch?.let { UnderlyingNetwork.unwatch(this, it) }
        networkWatch = null
        if (autoSelectSession) AutoSelect.end()
        autoSelectSession = false
    }

    private fun aetherSettingsOf(configJson: String): dev.cluvex.zedsecure.domain.config.AetherProfile? = runCatching {
        kotlinx.serialization.json.Json.decodeFromString(dev.cluvex.zedsecure.domain.config.AetherProfile.serializer(), configJson)
    }.getOrNull()


    /** Psiphon first, then Aether handshake through it (handshake_via=DE). */
    private fun startPsiphonHandshake(
        settings: dev.cluvex.zedsecure.domain.config.AetherProfile,
        laneInstance: Boolean = false,
        onReady: (Int) -> Unit,
    ) {
        // Lane Aether handshake gets its own Psiphon slot/dir, so
        // it cannot clobber a main/chain Psiphon beside it.
        val dataDir = java.io.File(
            filesDir, if (laneInstance) "psiphon-lane" else "psiphon",
        ).apply { mkdirs() }
        val socks = java.util.concurrent.atomic.AtomicInteger(LocalPorts.PSIPHON_SOCKS)
        val done = java.util.concurrent.atomic.AtomicBoolean(false)
        val config = dev.cluvex.zedsecure.domain.config.PsiphonConfigBuilder.build(
            profile = settings.handshakePsiphonProfile(),
            dataDirPath = dataDir.absolutePath,
            socksPort = LocalPortPicker.pick(LocalPorts.PSIPHON_SOCKS),
            httpPort = LocalPortPicker.pick(LocalPorts.PSIPHON_HTTP),
        )
        val c = PsiphonController(
            service = this,
            configJson = config,
            onSocksPort = { port -> socks.set(port) },
            onEstablished = { if (done.compareAndSet(false, true)) onReady(socks.get()) },
            onStopped = { if (done.compareAndSet(false, true)) onReady(-1) },
        )
        if (laneInstance) lanePsiphon = c else outerPsiphon = c
        if (!c.start()) { if (done.compareAndSet(false, true)) onReady(-1) }
    }

    private fun startAether(configJson: String, descriptor: ParcelFileDescriptor?, tunMtu: Int) {
        val settings = aetherSettingsOf(configJson)
        if (settings == null) {
            VpnManager.onError(getString(R.string.config_invalid)); stopEverything(); return
        }
        val controller = AetherController(this)
        aether = controller
        val enginePort = LocalPortPicker.pick(LocalPorts.AETHER)
        val port = freePairFor(localProxyPort)
        val egress = XrayJsonBuilder.aetherEgress(
            LocalPortPicker.pick(LocalPorts.AETHER_EGRESS, setOf(enginePort, port, port + 1)),
            settings,
        )
        val front = runCatching {
            StartPlanner(this).engineFront(
                enginePort, udp = true, egress = egress, lanes = perAppLanes,
            )
        }
            .onFailure { Log.e(TAG, "the routing front could not be built", it) }
            .getOrNull()
        if (front != null && !verifyLaneInbounds(front, "aether-front")) return
        if (front == null || !FrontCore.start(this, ported(front, port))) {
            VpnManager.onError(coreStartError(FrontCore.lastError))
            stopEverything(); return
        }
        val launchAether: (String?) -> Unit = { handshakeVia ->
        scope.launch(kotlinx.coroutines.Dispatchers.IO) {
            val arguments = dev.cluvex.zedsecure.domain.config.AetherCommand.build(
                settings, enginePort, controller.configPath, upstream = egress.upstream,
                handshakeVia = handshakeVia,
            )
            if (!controller.start(arguments) || !controller.awaitReady(enginePort, settings.readyBudgetMs)) {
                if (aether !== controller) return@launch
                VpnManager.onError(controller.failureMessage())
                stopEverything(); return@launch
            }
            if (aether !== controller) return@launch
            if (perAppLanes.isNotEmpty()) {
                if (descriptor == null) {
                    VpnManager.onError(getString(R.string.per_app_front_failed))
                    stopEverything(); return@launch
                }
                advance(VpnNotifications.Stage.Engine)
                startPerAppFront(
                    port,
                    SettingsRepository(this@ZedVpnService).settings.value,
                    descriptor,
                )
                return@launch
            }
            if (descriptor != null) {
                if (!bridge(descriptor, port, tunMtu, pipeline = true)) return@launch
            } else {
                advance(VpnNotifications.Stage.Engine)
            }
            VpnManager.activeSocksPort = port
            finishConnected()
        }
        }
        if (settings.usesHandshakeVia) {
            startPsiphonHandshake(settings) { psiphonPort ->
                if (psiphonPort <= 0) {
                    VpnManager.onError(getString(R.string.crosschain_outer_failed)); stopEverything()
                } else launchAether("socks5://127.0.0.1:$psiphonPort")
            }
        } else launchAether(null)
    }

    private fun startAetherEngine(
        configJson: String,
        upstreamPort: Int?,
        tcpOnlyUpstream: Boolean,
        outer: Boolean,
        preferredPort: Int = 0,
        instanceTag: String = "",
        laneInstance: Boolean = false,
        onReady: (Int) -> Unit,
    ) {
        val settings = aetherSettingsOf(configJson) ?: run {
            if (laneInstance) {
                laneEngineStartFailed(
                    outer = true, VpnManager.KIND_AETHER,
                    getString(R.string.config_invalid), onReady, lane = true,
                )
            } else onReady(-1)
            return
        }
        if (tcpOnlyUpstream && !settings.overMasque) {
            if (laneInstance) {
                laneEngineStartFailed(
                    outer = true, VpnManager.KIND_AETHER,
                    getString(R.string.crosschain_udp_unsupported, "WireGuard", engineLabel(crossOuterKind)),
                    onReady, lane = true,
                )
                return
            }
            VpnManager.onError(getString(R.string.crosschain_udp_unsupported, "WireGuard", engineLabel(crossOuterKind)))
            stopEverything(); return
        }
        val controller = AetherController(this, instanceTag)
        when {
            laneInstance -> laneAether = controller
            outer -> outerAether = controller
            else -> aether = controller
        }
        fun isCurrent() = when {
            laneInstance -> laneAether === controller
            outer -> outerAether === controller
            else -> aether === controller
        }
        val enginePort = if (preferredPort > 0) preferredPort else LocalPortPicker.pick(LocalPorts.AETHER, setOfNotNull(upstreamPort))
        val carrier = upstreamPort?.let { "socks5://127.0.0.1:$it" }
        val handshake = carrier != null && settings.carrierIsHandshake
        if (carrier == null && settings.usesHandshakeVia) {
            startPsiphonHandshake(settings, laneInstance = laneInstance) { psiphonPort ->
                if (psiphonPort <= 0) {
                    if (laneInstance) {
                        laneEngineStartFailed(
                            outer = true, VpnManager.KIND_AETHER,
                            getString(R.string.crosschain_outer_failed), onReady, lane = true,
                        )
                    } else onReady(-1)
                } else {
                    val args = dev.cluvex.zedsecure.domain.config.AetherCommand.build(
                        settings, enginePort, controller.configPath,
                        handshakeVia = "socks5://127.0.0.1:$psiphonPort",
                        tcpOnlyUpstream = tcpOnlyUpstream,
                    )
                    scope.launch(kotlinx.coroutines.Dispatchers.IO) {
                        val ok = controller.start(args) && controller.awaitReady(enginePort, settings.readyBudgetMs)
                        if (!isCurrent()) return@launch
                        if (ok) onReady(enginePort)
                        else laneEngineStartFailed(
                            outer, VpnManager.KIND_AETHER,
                            controller.failureMessage(), onReady, lane = laneInstance,
                        )
                    }
                }
            }
            return
        }
        scope.launch(kotlinx.coroutines.Dispatchers.IO) {
            val arguments = dev.cluvex.zedsecure.domain.config.AetherCommand.build(
                settings,
                enginePort,
                controller.configPath,
                upstream = carrier.takeUnless { handshake },
                handshakeVia = carrier.takeIf { handshake },
                tcpOnlyUpstream = tcpOnlyUpstream && !handshake,
            )
            val ok = controller.start(arguments) && controller.awaitReady(enginePort, settings.readyBudgetMs)
            if (!isCurrent()) return@launch
            if (ok) {
                onReady(enginePort)
            } else {
                laneEngineStartFailed(
                    outer, VpnManager.KIND_AETHER,
                    controller.failureMessage(), onReady, lane = laneInstance,
                )
            }
        }
    }

    /** The pinned radiance server tag from the engine config; blank = auto-select. */
    private fun lanternTagOf(configJson: String): String = runCatching {
        kotlinx.serialization.json.Json.decodeFromString(
            dev.cluvex.zedsecure.domain.config.ProfileSource.Lantern.serializer(), configJson,
        ).serverTag
    }.getOrDefault("")

    private fun startLantern(descriptor: ParcelFileDescriptor?, tunMtu: Int, serverTag: String) {
        val controller = LanternController(this)
        lantern = controller
        val port = LocalPortPicker.pick(LocalPorts.LANTERN)
        val httpPort = LocalPortPicker.pick(LocalPorts.LANTERN_HTTP, setOf(port))
        scope.launch(kotlinx.coroutines.Dispatchers.IO) {
            // Radiance fetches remote rule-sets (geoip-ir/geosite-ir) at
            // start; a slow/blocked fetch must not kill the connect, so
            // retry once with a fresh core — but ONLY on Timeout.
            // Exited/Missing will fail identically on a second core and
            // just burn another readiness budget before the real error
            // surfaces.
            var ready = controller.start(port, httpPort, serverTag) && controller.awaitReady()
            if (!ready && lantern === controller &&
                controller.failure == LanternController.Failure.Timeout
            ) {
                Log.i(TAG, "lantern timed out, retrying once")
                controller.stop()
                ready = controller.start(port, httpPort, serverTag) && controller.awaitReady()
            }
            if (!ready) {
                if (lantern !== controller) return@launch
                VpnManager.onError(controller.failureMessage())
                stopEverything(); return@launch
            }
            if (lantern !== controller) return@launch
            bridgeEngine(descriptor, port, tunMtu)
        }
    }

    /** Lantern as a cross-chain carrier: ready means its SOCKS port carries traffic. */
    private fun startLanternEngine(outer: Boolean, serverTag: String, preferredPort: Int = 0, instanceTag: String = "", laneInstance: Boolean = false, onReady: (Int) -> Unit) {
        val controller = LanternController(this, instanceTag)
        when {
            laneInstance -> laneLantern = controller
            outer -> outerLantern = controller
            else -> lantern = controller
        }
        fun isCurrent() = when {
            laneInstance -> laneLantern === controller
            outer -> outerLantern === controller
            else -> lantern === controller
        }
        val port = if (preferredPort > 0) preferredPort else LocalPortPicker.pick(LocalPorts.LANTERN)
        val httpPort = LocalPortPicker.pick(LocalPorts.LANTERN_HTTP, setOf(port))
        scope.launch(kotlinx.coroutines.Dispatchers.IO) {
            // Same one-retry rule as startLantern: Timeout only.
            var ok = controller.start(port, httpPort, serverTag) && controller.awaitReady()
            if (!ok && isCurrent() &&
                controller.failure == LanternController.Failure.Timeout
            ) {
                Log.i(TAG, "lantern carrier timed out, retrying once")
                controller.stop()
                ok = controller.start(port, httpPort, serverTag) && controller.awaitReady()
            }
            if (!isCurrent()) return@launch
            if (ok) {
                onReady(port)
            } else {
                laneEngineStartFailed(
                    outer, VpnManager.KIND_LANTERN,
                    controller.failureMessage(), onReady, lane = laneInstance,
                )
            }
        }
    }

    /** The Geph profile (with its unsealed secret) from the engine config. */
    private fun gephProfileOf(configJson: String): dev.cluvex.zedsecure.domain.config.GephProfile? =
        runCatching {
            kotlinx.serialization.json.Json.decodeFromString(
                dev.cluvex.zedsecure.domain.config.GephProfile.serializer(), configJson,
            )
        }.getOrNull()?.takeIf { it.isValid }

    private fun startGeph(descriptor: ParcelFileDescriptor?, tunMtu: Int, configJson: String) {
        val profile = gephProfileOf(configJson)
        if (profile == null) {
            VpnManager.onError(getString(R.string.config_invalid)); stopEverything(); return
        }
        if (!GephController.isSupported(this)) {
            VpnManager.onError(getString(R.string.geph_missing)); stopEverything(); return
        }
        val controller = GephController(this)
        geph = controller
        val port = LocalPortPicker.pick(LocalPorts.GEPH)
        val httpPort = LocalPortPicker.pick(LocalPorts.GEPH_HTTP, setOf(port))
        scope.launch(kotlinx.coroutines.Dispatchers.IO) {
            if (!controller.start(profile, port, httpPort) || !controller.awaitReady()) {
                if (geph !== controller) return@launch
                VpnManager.onError(controller.failureMessage())
                stopEverything(); return@launch
            }
            if (geph !== controller) return@launch
            bridgeEngine(descriptor, port, tunMtu)
        }
    }

    /** Geph as a cross-chain carrier: ready means its SOCKS port carries traffic. */
    private fun startGephEngine(outer: Boolean, configJson: String, preferredPort: Int = 0, instanceTag: String = "", laneInstance: Boolean = false, onReady: (Int) -> Unit) {
        val profile = gephProfileOf(configJson)
        if (profile == null || !GephController.isSupported(this)) {
            val message = getString(
                if (profile == null) R.string.config_invalid else R.string.geph_missing,
            )
            if (laneInstance) {
                laneEngineStartFailed(
                    outer = true, VpnManager.KIND_GEPH, message, onReady, lane = true,
                )
            } else {
                VpnManager.onError(message)
                stopEverything()
            }
            return
        }
        val controller = GephController(this, instanceTag)
        when {
            laneInstance -> laneGeph = controller
            outer -> outerGeph = controller
            else -> geph = controller
        }
        fun isCurrent() = when {
            laneInstance -> laneGeph === controller
            outer -> outerGeph === controller
            else -> geph === controller
        }
        val port = if (preferredPort > 0) preferredPort else LocalPortPicker.pick(LocalPorts.GEPH)
        val httpPort = LocalPortPicker.pick(LocalPorts.GEPH_HTTP, setOf(port))
        scope.launch(kotlinx.coroutines.Dispatchers.IO) {
            val started = controller.start(profile, port, httpPort)
            val ok = started && controller.awaitReady()
            if (!isCurrent()) return@launch
            if (ok) {
                onReady(port)
            } else {
                laneEngineStartFailed(
                    outer, VpnManager.KIND_GEPH,
                    controller.failureMessage(), onReady, lane = laneInstance,
                )
            }
        }
    }

    private class FirefoxEngineConfig(
        val subId: String,
        val settings: dev.cluvex.zedsecure.domain.config.FirefoxProfileSettings,
        val auth: dev.cluvex.zedsecure.domain.config.FirefoxStoredAuth,
    )

    private fun firefoxConfigOf(configJson: String): FirefoxEngineConfig? = runCatching {
        val wrapper = JSONObject(configJson)
        val settings = kotlinx.serialization.json.Json.decodeFromString(
            dev.cluvex.zedsecure.domain.config.FirefoxProfileSettings.serializer(),
            wrapper.getJSONObject("settings").toString(),
        )
        val auth = dev.cluvex.zedsecure.domain.config.FirefoxStoredAuth
            .fromStoredJson(wrapper.getJSONObject("auth").toString())
            ?: return@runCatching null
        FirefoxEngineConfig(wrapper.optString("subId"), settings, auth)
    }.getOrNull()

    private fun startFirefox(descriptor: ParcelFileDescriptor?, tunMtu: Int, configJson: String) {
        startFirefoxEngine(outer = false, configJson = configJson, upstreamPort = null) { port ->
            // TCP only: the routing front blocks UDP (udp = false)
            // instead of letting it leak around the CONNECT edge.
            LogBus.append("I/Firefox: TCP only, UDP is blocked by the routing front")
            bridgeEngine(descriptor, port, tunMtu, udp = false)
        }
    }

    /**
     * Firefox engine: local SOCKS -> TLS CONNECT edge. Alone it
     * dials the edge direct (protected socket); as a chain inner
     * ([upstreamPort] set, the Over-Aether path) both the control
     * plane and the edge ride the carrier SOCKS. As a carrier
     * ([outer]) it is the same engine handing its SOCKS port on.
     */
    private fun startFirefoxEngine(
        outer: Boolean,
        configJson: String,
        upstreamPort: Int?,
        preferredPort: Int = 0,
        laneInstance: Boolean = false,
        onReady: (Int) -> Unit,
    ) {
        val config = firefoxConfigOf(configJson)
        if (config == null) {
            laneEngineStartFailed(
                outer, VpnManager.KIND_FIREFOX,
                getString(R.string.firefox_no_session), onReady, lane = laneInstance,
            )
            return
        }
        val controller = FirefoxController(
            protectSocket = { socket -> runCatching { protect(socket) }.getOrDefault(false) },
            onAuthUpdated = { auth ->
                runCatching {
                    (application as dev.cluvex.zedsecure.ZedSecureApp).container
                        .configRepository.updateFirefoxAuth(config.subId, auth)
                }
            },
            onStopped = { reason ->
                if (reason != null) LogBus.append("W/Firefox: $reason")
            },
        )
        when {
            laneInstance -> laneFirefox = controller
            outer -> outerFirefox = controller
            else -> firefox = controller
        }
        fun isCurrent() = when {
            laneInstance -> laneFirefox === controller
            outer -> outerFirefox === controller
            else -> firefox === controller
        }
        val port = if (preferredPort > 0) preferredPort else LocalPortPicker.pick(LocalPorts.FIREFOX)
        scope.launch(kotlinx.coroutines.Dispatchers.IO) {
            val server = firefoxServerFor(config, upstreamPort)
            if (server == null) {
                if (!isCurrent()) return@launch
                laneEngineStartFailed(
                    outer, VpnManager.KIND_FIREFOX,
                    getString(R.string.firefox_no_servers), onReady, lane = laneInstance,
                )
                return@launch
            }
            val ok = controller.start(
                socksPort = port,
                server = server,
                auth = config.auth,
                apiSocksPort = upstreamPort,
                upstreamSocksPort = upstreamPort,
            ) && controller.awaitReady()
            if (!isCurrent()) return@launch
            if (ok) {
                onReady(port)
            } else {
                laneEngineStartFailed(
                    outer, VpnManager.KIND_FIREFOX,
                    getString(R.string.firefox_failed), onReady, lane = laneInstance,
                )
            }
        }
    }

    /**
     * The pinned edge from the profile, or (Auto / country pick) the
     * first usable exit from the fetched list matching the choice.
     * The list fetch rides [upstreamPort] when chained, so a region
     * block on Guardian is avoided exactly like the data plane.
     */
    private suspend fun firefoxServerFor(
        config: FirefoxEngineConfig,
        upstreamPort: Int?,
    ): dev.cluvex.zedsecure.domain.config.FirefoxServer? {
        val settings = config.settings
        if (settings.hostname.isNotBlank()) {
            return dev.cluvex.zedsecure.domain.config.FirefoxServer(
                countryCode = settings.countryCode,
                countryName = settings.countryCode,
                city = settings.city,
                hostname = settings.hostname,
                port = settings.port,
            )
        }
        val servers = runCatching {
            dev.cluvex.zedsecure.domain.config.FirefoxApi(upstreamPort).fetchServers()
        }.getOrElse {
            Log.e(TAG, "firefox server list fetch failed", it)
            return null
        }
        val usable = servers.filter { !it.quarantined && !it.locked }
        return usable.firstOrNull {
            (settings.countryCode.isBlank() ||
                it.countryCode.equals(settings.countryCode, ignoreCase = true)) &&
                (settings.city.isBlank() || it.city.equals(settings.city, ignoreCase = true))
        } ?: usable.firstOrNull()
    }

    private fun appsScriptProfileOf(configJson: String): dev.cluvex.zedsecure.domain.config.AppsScriptProfile? =
        runCatching {
            kotlinx.serialization.json.Json.decodeFromString(
                dev.cluvex.zedsecure.domain.config.AppsScriptProfile.serializer(), configJson,
            )
        }.getOrNull()?.normalized()?.takeIf { it.isValid }

    private fun startAppsScript(descriptor: ParcelFileDescriptor?, tunMtu: Int, configJson: String) {
        mainMhrProfile = appsScriptProfileOf(configJson)?.takeIf {
            it.kind == dev.cluvex.zedsecure.domain.config.AppsScriptProfile.KIND_MASTER_HTTP_RELAY
        }
        mainMhrProfile?.let {
            LogBus.append("I/MHR: stage=front-options split=${it.appSplitMode}:${it.appSplitPackages.size} blockQuic=${it.blockQuic} blockStun=${it.blockStunTurn} blockDoh=${it.blockDoh} bypassDoh=${it.bypassDoh}")
        }
        startAppsScriptEngine(outer = false, configJson = configJson) { port ->
            // TCP only (tunnel ops / HTTP fetch): the routing front
            // blocks UDP instead of leaking it around Google.
            LogBus.append("I/MHR: stage=bridge socksPort=$port tcp-only udp=blocked dns=plain-via-front (no dot853)")
            bridgeEngine(descriptor, port, tunMtu, udp = false)
        }
    }

    /**
     * Apps Script relay engine (Zyrln/MasterHttpRelay): local SOCKS5
     * + HTTP proxy fronting the domain-fronted script. Alone it
     * bridges the TUN through the routing front; as a carrier
     * ([outer]) it hands its SOCKS port to the chain inner. It never
     * dials through an upstream proxy (StartPlanner refuses it as a
     * chain inner).
     */
    private fun startAppsScriptEngine(
        outer: Boolean,
        configJson: String,
        preferredPort: Int = 0,
        laneInstance: Boolean = false,
        onReady: (Int) -> Unit,
    ) {
        val profile = appsScriptProfileOf(configJson)
        if (profile == null) {
            laneEngineStartFailed(
                outer, VpnManager.KIND_APPS_SCRIPT,
                getString(R.string.apps_script_invalid), onReady, lane = laneInstance,
            )
            return
        }
        val controller = AppsScriptController(
            context = this,
            protectSocket = { socket -> runCatching { protect(socket) }.getOrDefault(false) },
            onStopped = { reason ->
                if (reason != null) LogBus.append("E/MHR: stage=engine stopped reason=$reason")
            },
        )
        when {
            laneInstance -> laneAppsScript = controller
            outer -> outerAppsScript = controller
            else -> appsScript = controller
        }
        fun isCurrent() = when {
            laneInstance -> laneAppsScript === controller
            outer -> outerAppsScript === controller
            else -> appsScript === controller
        }
        val port = if (preferredPort > 0) preferredPort else LocalPortPicker.pick(LocalPorts.APPS_SCRIPT)
        val httpPort = LocalPortPicker.pick(LocalPorts.APPS_SCRIPT_HTTP, setOf(port))
        scope.launch(kotlinx.coroutines.Dispatchers.IO) {
            LogBus.append("I/MHR: stage=engine-start kind=${profile.kind} mode=${profile.mode} socksPort=$port httpPort=$httpPort")
            val started = controller.start(profile, port, httpPort)
            LogBus.append("I/MHR: stage=engine-started ok=$started; stage=readiness probing real traffic")
            val ok = started && controller.awaitReady()
            LogBus.append("I/MHR: stage=readiness ok=$ok")
            if (!isCurrent()) return@launch
            if (ok) {
                onReady(port)
            } else {
                laneEngineStartFailed(
                    outer, VpnManager.KIND_APPS_SCRIPT,
                    getString(R.string.apps_script_failed), onReady, lane = laneInstance,
                )
            }
        }
    }

    /**
     * Rakhsh (mosi VPN) on its embedded JNI core (librakhsh_jni.so,
     * native/rakhsh-jni): the profile's entry TOML is written to a
     * private runtime file with its route promoted to primary (the
     * other routes stay as failover links) and the loopback mixed
     * inbound moved to this run's SOCKS port, then the core is started
     * on that file and the TUN bridged onto its SOCKS port through the
     * usual routing front once traffic provably flows. A missing core
     * is an explicit error, never a fake connection.
     */
    private fun startRakhsh(configJson: String, descriptor: ParcelFileDescriptor?, tunMtu: Int) {
        val wrapper = runCatching { JSONObject(configJson) }.getOrNull()
        val toml = wrapper?.optString("toml").orEmpty()
        val carrier = wrapper?.optString("carrier").orEmpty()
        val address = wrapper?.optString("address").orEmpty()
        if (toml.isBlank() || carrier.isBlank() || address.isBlank()) {
            VpnManager.onError(getString(R.string.config_invalid)); stopEverything(); return
        }
        if (!RakhshNativeBridge.isSupported(this)) {
            VpnManager.onError(getString(R.string.rakhsh_missing)); stopEverything(); return
        }
        advance(VpnNotifications.Stage.Engine)
        val mark = startMark
        scope.launch(kotlinx.coroutines.Dispatchers.IO) {
            // LocalPorts has no Rakhsh slot yet; 10930 sits clear of
            // Lantern's 10920/10921 and the picker walks up if taken.
            val port = LocalPortPicker.pick(10930)
            val runtime = try {
                val dir = java.io.File(filesDir, "rakhsh").apply { mkdirs() }
                val file = java.io.File(dir, "entry.runtime.toml")
                val effective = dev.cluvex.zedsecure.data.config.RakhshToml.rewriteListenPort(
                    dev.cluvex.zedsecure.data.config.RakhshToml.promote(
                        toml,
                        dev.cluvex.zedsecure.data.config.RakhshToml.Route(carrier, address),
                    ),
                    port,
                )
                file.writeText(effective, Charsets.UTF_8)
                // Owner-only: the runtime copy holds the tunnel secrets.
                file.setReadable(false, false); file.setReadable(true, true)
                file.setWritable(false, false); file.setWritable(true, true)
                file
            } catch (e: Exception) {
                Log.e(TAG, "rakhsh runtime config could not be written", e)
                null
            }
            if (runtime == null) {
                VpnManager.onError(getString(R.string.rakhsh_invalid, "runtime config"))
                stopEverything(); return@launch
            }
            rakhshConfigFile = runtime
            if (stopRequests.get() != mark) {
                runCatching { runtime.delete() }
                return@launch
            }
            val rc = RakhshNativeBridge.start(runtime.absolutePath)
            if (rc != 0) {
                Log.e(TAG, "rakhsh core refused to start (code $rc)")
                VpnManager.onError(
                    if (rc == RakhshNativeBridge.LOAD_FAILED) {
                        getString(R.string.rakhsh_missing)
                    } else {
                        getString(R.string.rakhsh_start_failed, rc)
                    },
                )
                stopEverything(); return@launch
            }
            rakhshStarted = true
            if (!awaitRakhshReady(port, mark)) {
                if (stopRequests.get() != mark) return@launch
                VpnManager.onError(getString(R.string.rakhsh_timeout))
                stopEverything(); return@launch
            }
            if (stopRequests.get() != mark || !rakhshStarted) return@launch
            bridgeEngine(descriptor, port, tunMtu, udp = true)
        }
    }

    /**
     * Waits until the core's SOCKS port provably carries traffic (the
     * inbound can open before a lane is up), like Lantern's readiness
     * proof. False on timeout or when this session was superseded.
     */
    private fun awaitRakhshReady(port: Int, mark: Int): Boolean {
        val end = System.currentTimeMillis() + RAKHSH_READY_BUDGET_MS
        while (System.currentTimeMillis() < end) {
            if (stopRequests.get() != mark) return false
            val accepting = runCatching {
                java.net.Socket().use {
                    it.connect(java.net.InetSocketAddress("127.0.0.1", port), 300)
                }
            }.isSuccess
            if (accepting && TunnelReadiness.verify(port, timeoutMs = 6_000)) return true
            runCatching { Thread.sleep(1_000) }
        }
        return false
    }

    private fun stopRakhsh() {
        if (rakhshStarted) {
            rakhshStarted = false
            RakhshNativeBridge.stop()
        }
        rakhshConfigFile?.let { runCatching { it.delete() } }
        rakhshConfigFile = null
    }

    private fun startPsiphon(configJson: String, descriptor: ParcelFileDescriptor?, tunMtu: Int) {
        val socksPort = java.util.concurrent.atomic.AtomicInteger(0)
        val bridged = java.util.concurrent.atomic.AtomicBoolean(false)
        val controller = PsiphonController(
            service = this,
            configJson = configJson,
            onSocksPort = { port -> socksPort.set(port) },
            onEstablished = {
                if (bridged.compareAndSet(false, true)) bridgeEngine(descriptor, socksPort.get(), tunMtu)
            },
            onStopped = { reason ->
                onTunnelFailed(reason)
            },
        )
        psiphon = controller
        if (!controller.start()) stopEverything()
    }

    private fun bridgeEngine(
        descriptor: ParcelFileDescriptor?,
        enginePort: Int,
        tunMtu: Int,
        onion: Boolean = false,
        unreachable: Int? = null,
        udp: Boolean = false,
    ) {
        if (enginePort <= 0) {
            VpnManager.onError(getString(R.string.crosschain_inner_failed))
            stopEverything(); return
        }
        // Firefox data plane (main, chain inner, or carrier): DoT
        // (853) and FCM (5228-5230) can never succeed over its TCP
        // CONNECT edge — reject fast in the front instead of letting
        // apps hang on a doomed dial or fall back direct.
        val blockedPorts = if (kind == VpnManager.KIND_FIREFOX ||
            crossInnerKind == VpnManager.KIND_FIREFOX ||
            crossOuterKind == VpnManager.KIND_FIREFOX
        ) {
            FIREFOX_BLOCKED_PORTS
        } else {
            ""
        }
        // Apps Script/MHR in the data plane (main, or cross-chain
        // carrier/inner — a lane MHR never carries front DNS, that
        // resolves via the main): its block-doh refuses
        // cloudflare-dns.com:443, and the front's forced Cloudflare
        // DoH egresses through it, so every lookup died in a
        // block-doh loop. Plain TCP DNS for this front only; every
        // other engine keeps forced DoH, adult rule unchanged.
        val plainDns = kind == VpnManager.KIND_APPS_SCRIPT ||
            crossInnerKind == VpnManager.KIND_APPS_SCRIPT ||
            crossOuterKind == VpnManager.KIND_APPS_SCRIPT
        if (plainDns) {
            LogBus.append("I/MHR: stage=front-dns plain ${XrayJsonBuilder.PLAIN_DNS} (no DoH into block-doh)")
        }
        val front = runCatching {
            StartPlanner(this).engineFront(
                enginePort, onion, udp, blockedPorts = blockedPorts,
                lanes = perAppLanes, plainDns = plainDns,
            )
        }
            .onFailure { Log.e(TAG, "the routing front could not be built", it) }
            .getOrNull()
        val port = freePairFor(localProxyPort)
        if (front != null && !verifyLaneInbounds(front, "engine-front")) return
        if (front == null || !FrontCore.start(this, ported(front, port))) {
            VpnManager.onError(coreStartError(FrontCore.lastError))
            stopEverything(); return
        }
        val mhrSplitNeedsFront = mainMhrProfile != null &&
            mainMhrProfile!!.appSplitMode !=
                dev.cluvex.zedsecure.domain.config.AppsScriptProfile.SPLIT_ALL &&
            mainMhrProfile!!.appSplitPackages.isNotEmpty()
        if (perAppLanes.isNotEmpty() || mhrSplitNeedsFront) {
            // Engine main + lanes: sing-box front owns the TUN
            // (adopting the descriptor established in startTunnel),
            // default -> this engine front, lanes -> lane inbounds
            // baked into it. No descriptor = no TUN to route by
            // package: fail closed instead of leaking to main.
            if (descriptor == null) {
                LogBus.append("E/PerApp: engine main with lanes but no TUN descriptor; refusing")
                VpnManager.onError(getString(R.string.per_app_front_failed))
                stopEverything(); return
            }
            if (unreachable != null && !TunnelReadiness.verify(port)) {
                VpnManager.onError(getString(unreachable))
                stopEverything(); return
            }
            advance(VpnNotifications.Stage.Engine)
            startPerAppFront(
                port,
                SettingsRepository(this).settings.value,
                descriptor,
            )
            return
        }
        if (descriptor != null) {
            if (!bridge(descriptor, port, tunMtu, pipeline = true)) return
        } else {
            advance(VpnNotifications.Stage.Engine)
        }
        if (unreachable != null && !TunnelReadiness.verify(port)) {
            VpnManager.onError(getString(unreachable))
            stopEverything(); return
        }
        VpnManager.activeSocksPort = port
        finishConnected()
    }

    private fun bridge(
        descriptor: ParcelFileDescriptor,
        socksPort: Int,
        tunMtu: Int,
        pipeline: Boolean = false,
    ): Boolean {
        advance(VpnNotifications.Stage.Engine)

        val startHev = {
            HevTunCore.start(
                context = this,
                tun = descriptor,
                socksPort = socksPort,
                mtu = tunMtu,
                ipv4 = hevIpv4,
                ipv6 = hevIpv6,
                preferIpv6 = hevIpv6 != null,
                socksUser = localAuth?.user,
                socksPass = localAuth?.pass,
                pipeline = pipeline,
                logLevel = hevLogLevel,
                rwTimeout = hevRwTimeout,
                flowCheck = appGuard,
            )
        }
        var onZepTun = false
        val ok = if (useZepTun) {
            onZepTun = ZepTunCore.start(
                service = this,
                tun = descriptor,
                socksPort = socksPort,
                mtu = tunMtu,
                ipv4 = hevIpv4,
                ipv6 = hevIpv6,
                socksUser = localAuth?.user,
                socksPass = localAuth?.pass,
                pipeline = pipeline,
                logLevel = hevLogLevel,
                rwTimeout = hevRwTimeout,
            )
            if (onZepTun) {
                LogBus.append("I/tun zeptun ${ZepTunCore.version} carrying the tunnel")
                true
            } else {
                Log.w(TAG, "zeptun did not start; falling back to hev")
                LogBus.append("W/tun zeptun did not start, falling back to hev")
                startHev()
            }
        } else {
            startHev()
        }

        if (ok && onZepTun) {
            scope.launch {
                kotlinx.coroutines.delay(ZEPTUN_PROOF_MS)
                if (tun !== descriptor) return@launch
                if (!ZepTunCore.carryingTraffic()) {
                    LogBus.append("W/tun zeptun carried nothing (${ZepTunCore.stats()}), switching to hev")
                    Log.w(TAG, "zeptun carried nothing (${ZepTunCore.stats()}); switching to hev")
                    ZepTunCore.stop()
                    if (!startHev()) {
                        VpnManager.onError(getString(R.string.engine_failed_tunnel))
                        stopEverything()
                    }
                }
            }
        }

        if (!ok) {
            VpnManager.onError(getString(R.string.engine_failed_tunnel))
            stopEverything()
        } else {
            advance(VpnNotifications.Stage.Tunnel)
        }
        return ok
    }

    private fun advance(next: VpnNotifications.Stage) {
        if (connected) return
        stage = next
        runCatching { notify(connectingNotification()) }
        ZedWidgetProvider.refresh(this, force = true)
    }

    private fun connectingNotification(): android.app.Notification =
        notifications.build(
            server = remark,
            phase = VpnNotifications.Phase.Connecting(stage),
            protocolLabel = protocolLabel(),
            livePromotion = livePromotion,
        )

    private fun protocolLabel(): String {
        val label = when (kind) {
            VpnManager.KIND_PSIPHON -> "Psiphon"
            VpnManager.KIND_DNS_TUNNEL -> "DNS"
            VpnManager.KIND_MASTERDNS -> "MasterDNS"
            VpnManager.KIND_TOR -> "Tor"
            VpnManager.KIND_SSH -> "SSH"
            VpnManager.KIND_OPENCONNECT -> "OpenConnect"
            VpnManager.KIND_SINGBOX -> "sing-box"
            VpnManager.KIND_IKEV2 -> "IKEv2"
            VpnManager.KIND_SNISPOOF -> "Xray · SNI"
            VpnManager.KIND_AETHER -> "Aether"
            VpnManager.KIND_LANTERN -> "Lantern"
            VpnManager.KIND_GEPH -> "Geph"
            VpnManager.KIND_FIREFOX -> "Firefox"
            VpnManager.KIND_APPS_SCRIPT -> "Apps Script"
            VpnManager.KIND_WSTUNNEL -> "WStunnel"
            StartPlanner.KIND_RAKHSH -> "Rakhsh"

            VpnManager.KIND_CROSS_CHAIN ->
                "${engineLabel(crossInnerKind)} → ${engineLabel(crossOuterKind)}"
            else -> engineName
        }
        return if (proxyOnly) "$label · Proxy" else label
    }

    private fun engineLabel(k: String?): String = when (k) {
        VpnManager.KIND_PSIPHON -> "Psiphon"
        VpnManager.KIND_DNS_TUNNEL -> "DNS"
        VpnManager.KIND_MASTERDNS -> "MasterDNS"
        VpnManager.KIND_TOR -> "Tor"
        VpnManager.KIND_SSH -> "SSH"
        VpnManager.KIND_AETHER -> "Aether"
        VpnManager.KIND_LANTERN -> "Lantern"
        VpnManager.KIND_GEPH -> "Geph"
        VpnManager.KIND_FIREFOX -> "Firefox"
        VpnManager.KIND_APPS_SCRIPT -> "Apps Script"
        StartPlanner.KIND_RAKHSH -> "Rakhsh"
        else -> "Xray"
    }

    private fun finishConnected() {
        if (sealed || stopRequests.get() != startMark) {
            dropLateStart()
            return
        }
        connected = true
        if (reconnecting) LogBus.append("I/Kill switch: reconnected; traffic flows through the VPN again")
        reconnecting = false
        stopHoldWatch()
        retryDelayMs = RETRY_FIRST_MS
        geoReloadJob?.cancel()
        geoReloadJob = scope.launch {
            dev.cluvex.zedsecure.data.assets.GeoAutoFetch.ready.collect { reloadForGeoFiles() }
        }
        stage = VpnNotifications.Stage.Connected
        connectWhen = System.currentTimeMillis()
        watchNotificationSettings()
        VpnManager.onConnected(remark)
        notify(connectedNotification(0, 0, 0, 0))
        ZedWidgetProvider.refresh(this, force = true)
        startStatsLoop()
        watchNetworkType()
        watchUnderlyingNetwork()
    }

    private fun watchUnderlyingNetwork() {
        if (underlyingWatch != null || (kind != VpnManager.KIND_XRAY && kind != VpnManager.KIND_CROSS_CHAIN)) return
        // With net-merge on, both networks are deliberately up and
        // the balancer picks per connection; a core rebuild on
        // every underlying-network flip would thrash the session.
        val rebuilds = kind == VpnManager.KIND_XRAY &&
            SettingsRepository(this).settings.value.let {
                it.reconnectOnNetworkChange && !it.netMergeEnabled
            }
        underlyingNetwork = null
        val callback = object : android.net.ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: android.net.Network) {
                val previous = underlyingNetwork
                underlyingNetwork = network
                if (previous == null || previous == network) return
                underlyingJob?.cancel()
                underlyingJob = scope.launch {
                    delay(NETWORK_SETTLE_MS)
                    while (swappingCore) delay(SWAP_POLL_MS)
                    if (rebuilds && !autoSelectSession) rebuildForNetworkChange() else moveSingBoxServers()
                }
            }
        }
        UnderlyingNetwork.watch(this, callback)
            .onSuccess { underlyingWatch = callback }
            .onFailure { Log.w(TAG, "network change watch unavailable", it) }
    }

    private fun stopUnderlyingWatch() {
        underlyingJob?.cancel()
        underlyingJob = null
        underlyingWatch?.let { UnderlyingNetwork.unwatch(this, it) }
        underlyingWatch = null
        underlyingNetwork = null
    }

    private fun moveSingBoxServers() {
        if (!connected) return
        val moved = if (XrayController.coreSupported) runCatching { libv2ray.Libv2ray.networkChanged() }.getOrDefault(0L) else 0L
        if (moved > 0) LogBus.append("I/Network: the network changed; moved $moved sing-box connections to the new one")
    }

    private fun rebuildForNetworkChange() {
        if (!connected || kind != VpnManager.KIND_XRAY || swappingCore || killSwitchActive || reconnecting) return
        networkTypeJob?.cancel()
        val plan = StartPlanner(this).planActive(allowProxyOnly = proxyOnly)
        // Lane ports are deterministic, so a swap keeps the front
        // pointed at the right inbounds; but if assignments changed
        // mid-session the front itself is stale — refuse the swap
        // (reconnect applies the new lanes) instead of misrouting.
        val sameSession = plan is StartPlanner.Plan.Start && plan.kind == VpnManager.KIND_XRAY &&
            plan.proxyOnly == proxyOnly && plan.remark == remark &&
            plan.perAppLanes == perAppLanes &&
            plan.socksPort == (VpnManager.activeSocksPort ?: plan.socksPort)
        if (!sameSession) {
            LogBus.append("W/Network: the network changed; reconnect to move the tunnel onto it")
            return
        }
        swappingCore = true
        val started = try {
            val config = (plan as StartPlanner.Plan.Start).let { ported(reapplyNetMergeXray(it.configJson), it.socksPort) }
            XrayController.start(config) || run {
                Thread.sleep(SWAP_RETRY_MS)
                XrayController.start(config)
            }
        } finally {
            swappingCore = false
        }
        if (started) {
            builtNetworkType = NetworkKind.current(this)
            LogBus.append("I/Network: the network changed; the tunnel was rebuilt on the new one")
        } else {
            VpnManager.onError(coreStartError())
            stopEverything()
        }
    }

    private fun watchNetworkType() {
        if (networkTypeWatch != null || kind != VpnManager.KIND_XRAY || autoSelectSession) return
        val settings = SettingsRepository(this).settings.value
        val dependent = dev.cluvex.zedsecure.domain.config.RoutingMigration.effectiveRulesets(settings)
            .any { it.enabled && it.networkType.isNotEmpty() }
        if (!dependent) return
        builtNetworkType = NetworkKind.current(this)
        val callback = object : android.net.ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network: android.net.Network, caps: android.net.NetworkCapabilities) {
                val type = NetworkKind.of(caps) ?: return
                if (type == builtNetworkType) return
                networkTypeJob?.cancel()
                networkTypeJob = scope.launch {
                    delay(NETWORK_SETTLE_MS)
                    rebuildForNetworkType(type)
                }
            }
        }
        UnderlyingNetwork.watch(this, callback)
            .onSuccess { networkTypeWatch = callback }
            .onFailure { Log.w(TAG, "network type watch unavailable", it) }
    }

    private fun stopNetworkTypeWatch() {
        networkTypeJob?.cancel()
        networkTypeJob = null
        networkTypeWatch?.let { UnderlyingNetwork.unwatch(this, it) }
        networkTypeWatch = null
    }

    private fun rebuildForNetworkType(type: String) {
        if (!connected || kind != VpnManager.KIND_XRAY || autoSelectSession) return
        underlyingJob?.cancel()
        val plan = StartPlanner(this).planActive(allowProxyOnly = proxyOnly)
        // Lane ports are deterministic, so a swap keeps the front
        // pointed at the right inbounds; but if assignments changed
        // mid-session the front itself is stale — refuse the swap
        // (reconnect applies the new lanes) instead of misrouting.
        val sameSession = plan is StartPlanner.Plan.Start && plan.kind == VpnManager.KIND_XRAY &&
            plan.proxyOnly == proxyOnly && plan.remark == remark &&
            plan.perAppLanes == perAppLanes &&
            plan.socksPort == (VpnManager.activeSocksPort ?: plan.socksPort)
        if (!sameSession) {
            builtNetworkType = type
            LogBus.append("W/Routing: the network is now $type; reconnect to use the rules for it")
            return
        }
        swappingCore = true
        val started = try {
            (plan as StartPlanner.Plan.Start).let { XrayController.start(ported(reapplyNetMergeXray(it.configJson), it.socksPort)) }
        } finally {
            swappingCore = false
        }
        if (started) {
            builtNetworkType = type
            LogBus.append("I/Routing: the network is now $type; the rules for it are in use")
        } else {
            VpnManager.onError(coreStartError())
            stopEverything()
        }
    }

    private fun reloadForGeoFiles() {
        if (!connected || kind != VpnManager.KIND_XRAY) return
        if (autoSelectSession) {
            LogBus.append("I/Routing: geo files arrived; reconnect to use the rules that need them")
            return
        }
        val plan = StartPlanner(this).planActive(allowProxyOnly = proxyOnly)
        // Lane ports are deterministic, so a swap keeps the front
        // pointed at the right inbounds; but if assignments changed
        // mid-session the front itself is stale — refuse the swap
        // (reconnect applies the new lanes) instead of misrouting.
        val sameSession = plan is StartPlanner.Plan.Start && plan.kind == VpnManager.KIND_XRAY &&
            plan.proxyOnly == proxyOnly && plan.remark == remark &&
            plan.perAppLanes == perAppLanes &&
            plan.socksPort == (VpnManager.activeSocksPort ?: plan.socksPort)
        if (!sameSession) {
            LogBus.append("I/Routing: geo files arrived; reconnect to use the rules that need them")
            return
        }
        swappingCore = true
        val started = try {
            (plan as StartPlanner.Plan.Start).let { XrayController.start(ported(reapplyNetMergeXray(it.configJson), it.socksPort)) }
        } finally {
            swappingCore = false
        }
        if (started) {
            LogBus.append("I/Routing: geo files loaded; every routing rule is in use now")
        } else {
            VpnManager.onError(coreStartError())
            stopEverything()
        }
    }

    private fun connectedNotification(
        downBps: Long,
        upBps: Long,
        totalDown: Long,
        totalUp: Long,
    ): android.app.Notification = notifications.build(
        server = remark,
        phase = VpnNotifications.Phase.Connected,
        protocolLabel = protocolLabel(),
        downBps = downBps,
        upBps = upBps,
        totalDown = totalDown,
        totalUp = totalUp,
        connectedAt = connectWhen,
        showSpeed = showSpeed,
        livePromotion = livePromotion,
        chip = notifChip,
        bentoCard = bentoCard,
    )

    private var lastUidRx = -1L
    private var lastUidTx = -1L

    private fun uidTrafficDelta(): Pair<Long, Long> {
        val uid = android.os.Process.myUid()
        val rx = android.net.TrafficStats.getUidRxBytes(uid)
        val tx = android.net.TrafficStats.getUidTxBytes(uid)
        val unsupported = android.net.TrafficStats.UNSUPPORTED.toLong()
        if (rx == unsupported || tx == unsupported) return 0L to 0L
        val delta = if (lastUidRx < 0) {
            0L to 0L
        } else {
            (rx - lastUidRx).coerceAtLeast(0) to (tx - lastUidTx).coerceAtLeast(0)
        }
        lastUidRx = rx
        lastUidTx = tx
        return delta
    }

    private val powerManager by lazy { getSystemService(POWER_SERVICE) as android.os.PowerManager }

    private fun startStatsLoop() {
        statsJob?.cancel()
        statsJob = scope.launch {
            val startedAt = android.os.SystemClock.elapsedRealtime()
            var lastTickAt = startedAt
            var elapsed: Int
            var totalDown = 0L
            var totalUp = 0L

            var waitMs = dev.cluvex.zedsecure.domain.power.PowerPolicy.cadence(screenOn = true).tickMs
            var lastPollSec = 0
            var lastNotifySec = 0
            var wasAwake = true
            var shownKey: String? = null
            while (isActive) {
                kotlinx.coroutines.withTimeoutOrNull(waitMs) { statsWake.receive() }
                val running = when (kind) {
                    VpnManager.KIND_PSIPHON -> psiphon?.isRunning == true
                    VpnManager.KIND_DNS_TUNNEL -> dnsTunnel?.isRunning == true
                    VpnManager.KIND_MASTERDNS -> masterDns?.isRunning == true
                    VpnManager.KIND_TOR -> tor?.isRunning == true
                    VpnManager.KIND_SSH -> ssh?.isRunning == true
                    VpnManager.KIND_OPENCONNECT -> openConnect?.isRunning == true
                    VpnManager.KIND_SINGBOX -> singBox?.isRunning == true
                    VpnManager.KIND_AETHER -> aether?.isRunning == true
                    VpnManager.KIND_LANTERN -> lantern?.isRunning == true
                    VpnManager.KIND_GEPH -> geph?.isRunning == true
                    VpnManager.KIND_FIREFOX -> firefox?.isRunning == true
                    VpnManager.KIND_APPS_SCRIPT -> appsScript?.isRunning == true
                    StartPlanner.KIND_RAKHSH -> rakhshStarted

                    VpnManager.KIND_CROSS_CHAIN ->
                        engineAlive(crossInnerKind, outer = false) && engineAlive(crossOuterKind, outer = true)
                    else -> swappingCore || XrayController.isRunning
                }
                if (!running) { onTunnelFailed(null); break }
                val now = android.os.SystemClock.elapsedRealtime()
                val spanMs = (now - lastTickAt).coerceAtLeast(1L)
                lastTickAt = now
                elapsed = ((now - startedAt) / 1000).toInt()
                val awake = runCatching { powerManager.isInteractive }.getOrDefault(true)
                val cadence = dev.cluvex.zedsecure.domain.power.PowerPolicy.cadence(screenOn = awake)
                waitMs = cadence.tickMs

                val pollEvery = cadence.autoPollSeconds
                if (autoSelectSession && elapsed - lastPollSec >= pollEvery) {
                    lastPollSec = elapsed
                    pollAutoSelect()
                }

                val (down, up) = if (FrontCore.isRunning && !carrierOnFront) FrontCore.readTrafficDelta() else when (kind) {
                    VpnManager.KIND_XRAY, VpnManager.KIND_SNISPOOF -> XrayController.readTrafficDelta()

                    VpnManager.KIND_PSIPHON -> uidTrafficDelta()
                    VpnManager.KIND_OPENCONNECT -> { openConnect?.pokeStats(); openConnect?.trafficDelta() ?: (0L to 0L) }

                    VpnManager.KIND_SINGBOX -> singBox?.let { engine ->
                        val down = (engine.downlinkTotal - singBoxLastDown).coerceAtLeast(0)
                        val up = (engine.uplinkTotal - singBoxLastUp).coerceAtLeast(0)
                        singBoxLastDown = engine.downlinkTotal
                        singBoxLastUp = engine.uplinkTotal
                        down to up
                    } ?: (0L to 0L)

                    else -> XrayController.readTrafficDelta()
                }
                totalDown += down
                totalUp += up

                val downBps = down * 1000L / spanMs
                val upBps = up * 1000L / spanMs
                VpnManager.onMetrics(elapsed, downBps, upBps, totalDown, totalUp)
                lastDownBps = downBps
                lastUpBps = upBps
                lastTotalDown = totalDown
                lastTotalUp = totalUp

                if (!awake) {
                    wasAwake = false
                    continue
                }
                val woke = !wasAwake
                wasAwake = true
                if (woke || elapsed - lastNotifySec >= cadence.notifySeconds) {
                    lastNotifySec = elapsed
                    if (showSpeed) {
                        val key = notificationKey(downBps, upBps, totalDown, totalUp, elapsed)
                        if (woke || key != shownKey) {
                            shownKey = key
                            notify(connectedNotification(downBps, upBps, totalDown, totalUp))
                        }
                    }
                    ZedWidgetProvider.refresh(this@ZedVpnService)
                }
            }
        }
    }

    private val notifyLock = Any()
    @Volatile private var foregroundShown = false

    private fun notify(notification: android.app.Notification) {
        synchronized(notifyLock) {
            if (!foregroundShown) return
            getSystemService(NotificationManager::class.java)?.notify(VpnNotifications.NOTIFICATION_ID, notification)
        }
    }

    private val statsWake = kotlinx.coroutines.channels.Channel<Unit>(kotlinx.coroutines.channels.Channel.CONFLATED)
    private var screenReceiver: android.content.BroadcastReceiver? = null

    private fun watchScreen() {
        if (screenReceiver != null) return
        val receiver = object : android.content.BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                statsWake.trySend(Unit)
            }
        }
        val filter = android.content.IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_USER_PRESENT)
        }
        runCatching {
            androidx.core.content.ContextCompat.registerReceiver(
                this, receiver, filter, androidx.core.content.ContextCompat.RECEIVER_NOT_EXPORTED,
            )
        }.onSuccess { screenReceiver = receiver }
    }

    private fun unwatchScreen() {
        screenReceiver?.let { runCatching { unregisterReceiver(it) } }
        screenReceiver = null
    }

    private fun notificationKey(downBps: Long, upBps: Long, totalDown: Long, totalUp: Long, elapsed: Int): String =
        listOf(
            dev.cluvex.zedsecure.ui.format.formatRate(downBps), dev.cluvex.zedsecure.ui.format.formatRate(upBps),
            dev.cluvex.zedsecure.ui.format.formatBytes(totalDown), dev.cluvex.zedsecure.ui.format.formatBytes(totalUp),
            remark, engineName, elapsed / 60,
        ).joinToString("|")

    private fun VpnService.Builder.applyAppRules(settings: AppSettings, selfInTunnel: Boolean = false) {
        val self = packageName
        if (!settings.perAppProxyEnabled) {
            if (!selfInTunnel) runCatching { addDisallowedApplication(self) }
            return
        }
        if (settings.perAppPackages.isEmpty()) {
            if (settings.perAppBypassMode) {
                // Exclude mode with an empty list = all apps, as labelled.
                if (!selfInTunnel) runCatching { addDisallowedApplication(self) }
                return
            }
            // Include mode with nothing selected must NOT silently become
            // "all apps". Fail closed: only this app is allowed into the
            // tunnel, so no user app is proxied until apps are picked.
            Log.e(
                TAG,
                "Per-app include mode with no apps selected: refusing to tunnel all apps; " +
                    "only $self is allowed. Select apps or switch per-app mode off.",
            )
            LogBus.append(
                "E/Per-app include mode has no apps selected, so no app will use the tunnel. " +
                    "Pick apps in Per-app proxy, or switch it off.",
            )
            runCatching { addAllowedApplication(self) }
            return
        }
        if (settings.perAppBypassMode) {
            (settings.perAppPackages + self).forEach { pkg ->
                runCatching { addDisallowedApplication(pkg) }
            }
        } else {
            settings.perAppPackages.forEach { pkg ->
                if (pkg == self && !selfInTunnel) return@forEach
                runCatching { addAllowedApplication(pkg) }
            }
            if (selfInTunnel && self !in settings.perAppPackages) {
                runCatching { addAllowedApplication(self) }
            }
        }
    }

    /** App lists for the per-app front TUN, mirroring
     *  SingBoxEngine.applyAppLists: assigned apps are always in the
     *  tunnel, even in include/exclude per-app proxy modes. */
    private fun VpnService.Builder.applyPerAppFrontAppRules(settings: AppSettings) {
        val self = packageName
        val assigned = perAppLanes.flatMap { it.packages }.toSet()
        val userInclude = settings.perAppProxyEnabled && !settings.perAppBypassMode
        val userExclude = settings.perAppProxyEnabled && settings.perAppBypassMode
        if (userInclude) {
            val allowed = (settings.perAppPackages + assigned - self).distinct()
            if (allowed.isEmpty()) {
                runCatching { addAllowedApplication(self) }
            } else {
                allowed.forEach { pkg -> runCatching { addAllowedApplication(pkg) } }
            }
            return
        }
        val disallowed = ((if (userExclude) settings.perAppPackages - assigned else emptySet()) + self)
            .distinct()
        disallowed.forEach { pkg -> runCatching { addDisallowedApplication(pkg) } }
    }

    private fun sniSpoofEdgeIp(configJson: String): String? = sniSpoofEdgeIpOrNull(configJson).also {
        if (it == null) Log.w(TAG, "SNI-spoof: could not resolve the edge IP; it will NOT be excluded")
        else Log.i(TAG, "SNI-spoof edge resolved to $it")
    }

    private fun sniSpoofEdgeIpOrNull(configJson: String): String? = runCatching {
        val wrapper = JSONObject(configJson)
        val sni = wrapper.optJSONObject("sni") ?: return null
        val clean = sni.optString("cleanIp").orEmpty()
        if (clean.isNotBlank()) return clean
        val xray = wrapper.optJSONObject("xray") ?: return null
        val host = readProxyOutbound(xray)?.first ?: return null
        java.net.InetAddress.getByName(host).hostAddress
    }.getOrNull()

    /**
     * [ipv6] is the settings toggle (carry v6 through the tunnel).
     * The ::/0 capture itself is unconditional — with IPv6 off the
     * captured traffic is dropped by the stack/front, never routed
     * around the VPN. Only the LAN-bypass v6 split is toggle-gated:
     * with IPv6 off, LAN v6 is captured-and-dropped too.
     */
    private fun VpnService.Builder.addLanAwareRoutes(
        bypassLan: Boolean,
        ipv6: Boolean,
        excludeIp: String? = null,
    ) {
        if (excludeIp != null && Build.VERSION.SDK_INT >= 33) {
            val excluded = runCatching {
                excludeRoute(android.net.IpPrefix(java.net.InetAddress.getByName(excludeIp), 32))
                true
            }.getOrDefault(false)
            if (excluded) {
                Log.i(TAG, "excludeRoute: SNI-spoof edge $excludeIp kept off the tunnel")
                if (bypassLan) {
                    LAN_BYPASS_ROUTES.forEach { cidr ->
                        val slash = cidr.indexOf('/')
                        runCatching { addRoute(cidr.substring(0, slash), cidr.substring(slash + 1).toInt()) }
                    }
                } else {
                    addRoute("0.0.0.0", 0)
                }
                runCatching { addRoute("::", 0) }
                return
            }
        }

        if (!bypassLan && excludeIp != null) {
            val split = RouteSplit.defaultExcluding(excludeIp)
            if (split.isNotEmpty()) {
                Log.i(TAG, "routing around SNI-spoof edge $excludeIp (${split.size} routes)")
                split.forEach { (addr, prefix) -> runCatching { addRoute(addr, prefix) } }
                runCatching { addRoute("::", 0) }
                return
            }
        }
        if (bypassLan) {
            LAN_BYPASS_ROUTES.forEach { cidr ->
                val slash = cidr.indexOf('/')
                runCatching { addRoute(cidr.substring(0, slash), cidr.substring(slash + 1).toInt()) }
            }
        } else {
            addRoute("0.0.0.0", 0)
        }
        if (bypassLan && ipv6) {
            addRoute("2000::", 3)
            addRoute("fc00::", 18)
        } else {
            addRoute("::", 0)
        }
    }

    private fun shouldBypassLan(settings: AppSettings, configJson: String, kind: String): Boolean =
        when (settings.vpnBypassLan) {
            VpnBypassLan.Bypass -> true
            VpnBypassLan.NotBypass -> false
            VpnBypassLan.FollowConfig ->
                if (kind == VpnManager.KIND_XRAY || kind == VpnManager.KIND_SNISPOOF) {
                    configRoutesPrivateDirect(configJson)
                } else {
                    RoutingMigration.effectiveRulesets(settings).any { rule ->
                        rule.enabled && rule.outboundTag == RulesetItem.OUTBOUND_DIRECT &&
                            (rule.domain.any(::isPrivateMatcher) || rule.ip.any(::isPrivateMatcher))
                    }
                }
        }

    private fun configRoutesPrivateDirect(configJson: String): Boolean = runCatching {
        val root = JSONObject(configJson)

        val xray = root.optJSONObject("xray") ?: root
        val rules = xray.optJSONObject("routing")?.optJSONArray("rules") ?: return false
        for (i in 0 until rules.length()) {
            val rule = rules.optJSONObject(i) ?: continue
            if (rule.optString("outboundTag") != "direct") continue
            for (key in arrayOf("domain", "ip")) {
                val arr = rule.optJSONArray(key) ?: continue
                for (j in 0 until arr.length()) {
                    if (isPrivateMatcher(arr.optString(j))) return true
                }
            }
        }
        false
    }.getOrDefault(false)

    private fun isPrivateMatcher(entry: String): Boolean =
        entry == "geoip:private" || entry == "geosite:private" ||
            entry == "192.168.0.0/16" || entry == "10.0.0.0/8" || entry == "172.16.0.0/12"

    private fun watchNotificationSettings() {
        notifSettingsJob?.cancel()
        val repository = (application as dev.cluvex.zedsecure.ZedSecureApp).container.settingsRepository
        notifSettingsJob = scope.launch {
            repository.settings
                .map { s ->
                    listOf(s.speedInNotification, s.liveNotification, s.notifChip, s.notifStyle, s.appDesign, s.bento.palette, s.accentColor, s.dynamicColor)
                }
                .distinctUntilChanged()
                .drop(1)
                .collect {
                    val s = repository.settings.value
                    showSpeed = s.speedInNotification
                    livePromotion = s.liveNotification
                    notifChip = s.notifChip
                    bentoCard = !s.liveNotification && s.notifStyle == dev.cluvex.zedsecure.domain.model.NotifStyle.Bento
                    if (connected) notify(connectedNotification(lastDownBps, lastUpBps, lastTotalDown, lastTotalUp))
                }
        }
    }

    private fun stopEngines() {
        stopLazyLaneWatcher()
        geoReloadJob?.cancel()
        geoReloadJob = null
        notifSettingsJob?.cancel()
        notifSettingsJob = null
        statsJob?.cancel()
        stopNetworkTypeWatch()
        stopUnderlyingWatch()
        stopAutoSelectSession()
        // Front/Xray first: while they run, a dead engine SOCKS makes
        // Xray flood app/dns EOF errors for the whole teardown.
        XrayController.stop()
        NetMergeController.stop(this)
        FrontCore.stop()
        ZepTunCore.stop()
        HevTunCore.stop()
        psiphon?.stop(); psiphon = null
        dnsTunnel?.stop(); dnsTunnel = null
        masterDns?.stop(); masterDns = null
        tor?.stop(); tor = null
        aether?.stop(); aether = null
        outerAether?.stop(); outerAether = null
        lantern?.stop(); lantern = null
        outerLantern?.stop(); outerLantern = null
        geph?.stop(); geph = null
        outerGeph?.stop(); outerGeph = null
        firefox?.shutdown(); firefox = null
        outerFirefox?.shutdown(); outerFirefox = null
        appsScript?.shutdown(); appsScript = null
        outerAppsScript?.shutdown(); outerAppsScript = null
        ssh?.stop(); ssh = null
        sniSpoof?.stop(); sniSpoof = null
        wsTunnel?.stop(); wsTunnel = null
        stopRakhsh()
        openConnect?.stop(); openConnect = null
        singBox?.stop(); singBox = null
        outerPsiphon?.stop(); outerPsiphon = null
        outerTor?.stop(); outerTor = null
        outerSsh?.stop(); outerSsh = null
        outerDnsTunnel?.stop(); outerDnsTunnel = null
        outerMasterDns?.stop(); outerMasterDns = null
        laneAether?.stop(); laneAether = null
        laneLantern?.stop(); laneLantern = null
        laneGeph?.stop(); laneGeph = null
        laneFirefox?.shutdown(); laneFirefox = null
        laneAppsScript?.shutdown(); laneAppsScript = null
        lanePsiphon?.stop(); lanePsiphon = null
        laneTor?.stop(); laneTor = null
        laneSsh?.stop(); laneSsh = null
        laneDnsTunnel?.stop(); laneDnsTunnel = null
        laneMasterDns?.stop(); laneMasterDns = null
    }

    private fun resetSessionState() {
        statsJob?.cancel()
        statsJob = null
        connected = false
        connectWhen = 0L
        crossInnerKind = null
        carrierOnFront = false
        // Never carry lanes from a previous session into a new start:
        // every start path either sets them from its plan or rebuilds
        // them on CMD_START (rebuildPerAppLanes).
        perAppLanes = emptyList()
        registeredRawLanes.clear()

        lastUidRx = -1L
        lastUidTx = -1L
    }

    private val stopRequests = java.util.concurrent.atomic.AtomicInteger()

    @Volatile private var startMark = 0

    @Volatile private var lastCommandId = 0

    @Volatile private var latestStopId = 0

    @Volatile private var sealed = false

    private val teardownLock = java.util.concurrent.locks.ReentrantLock()

    private val teardownDone = teardownLock.newCondition()

    private var teardownsPending = 0

    private val teardownRunner = java.util.concurrent.ThreadPoolExecutor(
        0, 1, 5L, java.util.concurrent.TimeUnit.SECONDS, java.util.concurrent.LinkedBlockingQueue<Runnable>(),
    ) { task -> Thread(task, "zed-teardown") }

    private val ownsEngines: Boolean
        get() = current.let { it == null || it === this }

    private fun stopEverything() {
        if (!ownsEngines) {
            LogBus.append("I/A newer session owns the tunnel; the old one is not stopping it")
            return
        }
        if (reconnecting && !userStop && killSwitchEnabled && ensureKillSwitchTun()) {
            holdTraffic(null)
            return
        }
        stopRequests.incrementAndGet()
        latestStopId = lastCommandId
        stopHoldWatch()
        reconnecting = false
        localAuth = null
        dev.cluvex.zedsecure.domain.config.LocalProxyAuth.end()
        val tunToClose = tun
        tun = null
        connected = false
        VpnManager.onDisconnected(keepError = !userStop)
        statsJob?.cancel()
        synchronized(notifyLock) { foregroundShown = false }
        stopForeground(Service.STOP_FOREGROUND_REMOVE)
        runCatching { getSystemService(NotificationManager::class.java)?.cancel(VpnNotifications.NOTIFICATION_ID) }
        ZedWidgetProvider.refresh(this, force = true)

        beginTeardown()
        if (Looper.myLooper() != Looper.getMainLooper()) {
            teardown(tunToClose)
        } else {
            runTeardown { teardown(tunToClose) }
        }
        // Domain/IP kill switch resumes blocklist-only mode after
        // the main VPN stops, when enabled (hand-off back).
        resumeBlocklistIfEnabled()
    }

    private fun dropLateStart() {
        if (!ownsEngines) {
            LogBus.append("I/A newer session owns the tunnel; ignoring a late start from the old one")
            return
        }
        LogBus.append("I/Disconnect came while connecting; closing what was still starting")
        val late = tun
        tun = null
        connected = false
        VpnManager.onDisconnected(keepError = true)
        beginTeardown()
        runTeardown { teardown(late) }
        resumeBlocklistIfEnabled()
    }

    private fun runTeardown(work: () -> Unit) {
        runCatching { teardownRunner.execute { work() } }
            .onFailure { Thread({ work() }, "zed-teardown").start() }
    }

    private fun beginTeardown() {
        teardownLock.lock()
        try {
            teardownsPending++
        } finally {
            teardownLock.unlock()
        }
    }

    private fun teardown(tunToClose: ParcelFileDescriptor?) {
        val began = android.os.SystemClock.elapsedRealtime()
        try {
            if (ownsEngines) {
                runCatching { stopEngines() }.onFailure { Log.w(TAG, "stopping the engines failed", it) }
            }
            runCatching { tunToClose?.close() }
        } finally {
            teardownLock.lock()
            try {
                teardownsPending = (teardownsPending - 1).coerceAtLeast(0)
                teardownDone.signalAll()
            } finally {
                teardownLock.unlock()
            }
        }
        val took = android.os.SystemClock.elapsedRealtime() - began
        if (took >= SLOW_TEARDOWN_MS) LogBus.append("W/Disconnect: closing the engines took ${took}ms")
        synchronized(notifyLock) {
            if (!foregroundShown) {
                runCatching { getSystemService(NotificationManager::class.java)?.cancel(VpnNotifications.NOTIFICATION_ID) }
            }
        }
        // Keep the service alive when the blocklist TUN is about to
        // resume in it (resumeBlocklistIfEnabled after stopEverything).
        if (!blocklistResumePending()) {
            val stopId = latestStopId
            if (stopId == 0) stopSelf() else stopSelfResult(stopId)
        }
    }

    private fun awaitTeardown() {
        if (Looper.myLooper() == Looper.getMainLooper()) return
        val deadline = android.os.SystemClock.elapsedRealtime() + TEARDOWN_WAIT_MS
        teardownLock.lock()
        try {
            while (teardownsPending > 0) {
                val left = deadline - android.os.SystemClock.elapsedRealtime()
                if (left <= 0) {
                    LogBus.append("W/Disconnect: the last session is still closing after ${TEARDOWN_WAIT_MS / 1000}s; connecting anyway")
                    return
                }
                runCatching { teardownDone.await(left, java.util.concurrent.TimeUnit.MILLISECONDS) }
                    .onFailure { return }
            }
        } finally {
            teardownLock.unlock()
        }
    }

    private fun armTorBootstrapDeadline(
        bridged: java.util.concurrent.atomic.AtomicBoolean,
        lane: Boolean = false,
        onLaneTimeout: (() -> Unit)? = null,
    ) {
        scope.launch {
            kotlinx.coroutines.delay(TOR_BOOTSTRAP_TIMEOUT_MS)
            if (bridged.get()) return@launch
            if (lane) {
                // Lane bootstrap timeout degrades that lane alone;
                // it must never fail the main tunnel.
                LogBus.append(
                    "E/PerApp: tor lane bootstrap timed out after " +
                        "${TOR_BOOTSTRAP_TIMEOUT_MS / 1000}s (lane degraded blocked)",
                )
                if (bridged.compareAndSet(false, true)) onLaneTimeout?.invoke()
            } else if (VpnManager.status.value.state.isTransitioning) {
                LogBus.append("E/Tor bootstrap timed out after ${TOR_BOOTSTRAP_TIMEOUT_MS / 1000}s")
                onTunnelFailed(getString(R.string.tor_bootstrap_timeout))
            }
        }
    }

    private fun ensureKillSwitchTun(): Boolean {
        if (tun != null) return true
        return runCatching {
            val b = Builder()
                .setSession(getString(R.string.kill_switch))
                .setMtu(1400)
                .addAddress("10.111.222.1", 32)
                // v6 address too, so the ::/0 route actually captures
                // (a route without an address leaves v6 source
                // selection on the physical network).
                .addAddress("fdfe:dcba:9876::1", 126)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)

            runCatching { b.addDisallowedApplication(packageName) }
            tun = b.establish()
            tun != null
        }.getOrElse {
            Log.w(TAG, "kill-switch tun failed", it)
            false
        }
    }

    private fun onTunnelFailed(reason: String?) {
        if (userStop || killSwitchActive || swappingCore) return
        if (killSwitchEnabled && (connected || reconnecting) && ensureKillSwitchTun()) {
            holdTraffic(reason)
        } else {
            if (reason != null) VpnManager.onError(reason)
            stopEverything()
        }
    }

    private fun holdTraffic(reason: String?) {
        killSwitchActive = true
        reconnecting = false
        connected = false
        stopEngines()
        ensureKillSwitchTun()
        VpnManager.onError(reason ?: getString(R.string.kill_switch))
        runCatching {
            notify(
                notifications.build(
                    server = remark,
                    phase = VpnNotifications.Phase.Failed(
                        reason = getString(R.string.notif_kill_switch_body),
                    ),
                    protocolLabel = protocolLabel(),
                ),
            )
        }
        ZedWidgetProvider.refresh(this, force = true)
        watchForNetwork()
        scheduleRetry(retryDelayMs)
        retryDelayMs = (retryDelayMs * 2).coerceAtMost(RETRY_MAX_MS)
    }

    private fun watchForNetwork() {
        if (holdWatch != null) return
        val cm = getSystemService(android.net.ConnectivityManager::class.java) ?: return
        val request = android.net.NetworkRequest.Builder()
            .addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val callback = object : android.net.ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: android.net.Network) {
                val fresh = holdNetworks.add(network)
                if (fresh) networkCameBack()
            }

            override fun onCapabilitiesChanged(network: android.net.Network, caps: android.net.NetworkCapabilities) {
                if (caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED) && holdNetworks.add(network)) {
                    networkCameBack()
                }
            }

            override fun onLost(network: android.net.Network) {
                holdNetworks.remove(network)
            }
        }
        holdNetworks.clear()
        runCatching { cm.registerNetworkCallback(request, callback) }
            .onSuccess { holdWatch = callback }
            .onFailure { Log.w(TAG, "kill-switch network watch unavailable", it) }
    }

    private fun networkCameBack() {
        if (userStop) return
        if (reconnecting) {
            val running = android.os.SystemClock.elapsedRealtime() - attemptStartedAt
            if (running < STALE_ATTEMPT_MS) return
            LogBus.append("I/Kill switch: the network changed during a reconnect; starting it again")
            retryDelayMs = RETRY_FIRST_MS
            onTunnelFailed(null)
            return
        }
        if (!killSwitchActive) return
        retryDelayMs = RETRY_FIRST_MS
        scheduleRetry(NETWORK_SETTLE_MS)
    }

    private fun stopHoldWatch() {
        retryJob?.cancel()
        retryJob = null
        attemptJob?.cancel()
        attemptJob = null
        holdWatch?.let { cb ->
            runCatching { getSystemService(android.net.ConnectivityManager::class.java)?.unregisterNetworkCallback(cb) }
        }
        holdWatch = null
        holdNetworks.clear()
    }

    private fun scheduleRetry(delayMs: Long) {
        retryJob?.cancel()
        retryJob = scope.launch {
            delay(delayMs)
            retryFromHold()
        }
    }

    private fun retryFromHold() {
        if (userStop || !killSwitchActive || reconnecting) return
        if (holdWatch != null && holdNetworks.isEmpty()) {
            LogBus.append("I/Kill switch: no network yet; reconnecting once one is back")
            return
        }
        LogBus.append("I/Kill switch: reconnecting")
        reconnecting = true
        startMark = stopRequests.get()
        attemptStartedAt = android.os.SystemClock.elapsedRealtime()
        attemptJob?.cancel()
        attemptJob = scope.launch {
            delay(RECONNECT_ATTEMPT_MS)
            if (reconnecting && !connected && !userStop) {
                LogBus.append("W/Kill switch: the reconnect did not finish in ${RECONNECT_ATTEMPT_MS / 1000}s; trying again")
                onTunnelFailed(null)
            }
        }
        stage = VpnNotifications.Stage.Preparing
        runCatching { notify(connectingNotification()) }
        when (val plan = StartPlanner(this).planActive(allowProxyOnly = false)) {
            is StartPlanner.Plan.Start -> {
                VpnManager.onStarting(plan.remark)
                remark = plan.remark
                kind = plan.kind
                engineName = plan.engine
                proxyOnly = plan.proxyOnly
                perAppLanes = plan.perAppLanes
                startLaneEngines(plan.laneEngines) {
                    startTunnel(plan.configJson, plan.socksPort, plan.kind)
                }
            }
            is StartPlanner.Plan.Ikev2 -> holdTraffic(getString(R.string.engine_ikev2_needs_app))
            is StartPlanner.Plan.Failure -> holdTraffic(plan.message)
        }
    }

    override fun onRevoke() {
        userStop = true
        stopEverything()
    }

    override fun onDestroy() {
        synchronized(notifyLock) {
            foregroundShown = false
            sealed = true
        }
        if (current === this) current = null
        runCatching { getSystemService(NotificationManager::class.java)?.cancel(VpnNotifications.NOTIFICATION_ID) }
        val leftover = tun
        if (leftover != null) {
            tun = null
            connected = false
            VpnManager.onDisconnected(keepError = true)
            beginTeardown()
            runTeardown { teardown(leftover) }
        }
        if (VpnSocketGuard.service === this) VpnSocketGuard.service = null
        dev.cluvex.zedsecure.core.dialer.BrowserDialerManager.stop()
        unwatchScreen()
        XrayController.onCoreShutdown = null
        scope.cancel()
        super.onDestroy()
    }

    override fun dump(fd: java.io.FileDescriptor, writer: java.io.PrintWriter, args: Array<out String>?) {
        writer.println("engine=$kind tun=${tun != null} core=${XrayController.isRunning}")
        writer.println("crypto=" + XrayController.cryptoAcceleration())
        writer.println(ZepTunCore.stats())
        writer.println()
        writer.println(XrayController.runtimeReport(if (args?.contains("all") == true) 40 else 12))
    }

    private fun startInForeground(notification: android.app.Notification) {
        runCatching { notifications.createChannel() }
        synchronized(notifyLock) { foregroundShown = true }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(VpnNotifications.NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(VpnNotifications.NOTIFICATION_ID, notification)
        }
    }

    private fun crossChainHasDnsTunnel(wrapper: String): Boolean = runCatching {
        val o = JSONObject(wrapper)
        val dns = setOf(VpnManager.KIND_DNS_TUNNEL, VpnManager.KIND_MASTERDNS)
        o.optString("innerKind") in dns || o.optString("outerKind") in dns
    }.getOrDefault(false)

    private fun engineAlive(k: String?, outer: Boolean): Boolean = when (k) {
        VpnManager.KIND_PSIPHON -> (if (outer) outerPsiphon else psiphon)?.isRunning == true
        VpnManager.KIND_DNS_TUNNEL -> (if (outer) outerDnsTunnel else dnsTunnel)?.isRunning == true
        VpnManager.KIND_MASTERDNS -> masterDns?.isRunning == true
        VpnManager.KIND_TOR -> (if (outer) outerTor else tor)?.isRunning == true
        VpnManager.KIND_SSH -> (if (outer) outerSsh else ssh)?.isRunning == true
        VpnManager.KIND_AETHER -> (if (outer) outerAether else aether)?.isRunning == true
        VpnManager.KIND_LANTERN -> (if (outer) outerLantern else lantern)?.isRunning == true
        VpnManager.KIND_GEPH -> (if (outer) outerGeph else geph)?.isRunning == true
        VpnManager.KIND_FIREFOX -> (if (outer) outerFirefox else firefox)?.isRunning == true
        VpnManager.KIND_APPS_SCRIPT -> (if (outer) outerAppsScript else appsScript)?.isRunning == true
        StartPlanner.KIND_RAKHSH -> rakhshStarted
        else -> if (outer && carrierOnFront) FrontCore.isRunning else XrayController.isRunning
    }

    /**
     * Start per-app lane engines (Aether/Firefox/Lantern/...) beside
     * the main config, each on its deterministic lane port and lane
     * controller slot. A lane failure degrades that lane alone
     * (log + Failed status, apps blocked on their lane inbound);
     * assigned apps never silently ride the main config and the
     * main/other lanes are never killed by one lane.
     */
    /** True when [laneKind] is a lazy lane engine. */
    private fun isLazyLaneKind(laneKind: String): Boolean =
        lazyLaneEngines.any { it.kind == laneKind }

    /**
     * Engine start failure. [lane] must be explicit, never inferred
     * from kind: with [xray, aether] main + aether lane, the chain
     * carrier and the lane share a kind, and a carrier failure must
     * still stop the start while a lane failure degrades alone.
     */
    private fun laneEngineStartFailed(
        outer: Boolean,
        laneKind: String,
        message: String,
        onReady: (Int) -> Unit,
        lane: Boolean = false,
    ) {
        if (lane || (outer && isLazyLaneKind(laneKind))) {
            LogBus.append(
                "E/PerApp: lane engine $laneKind failed to start: $message " +
                    "(assigned apps stay blocked on their lane, main and other lanes unaffected)",
            )
            lazyLaneEngines.firstOrNull { it.kind == laneKind }?.let {
                setLazyLaneState(
                    it,
                    dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneState.Failed,
                    dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneReason.StartFailed,
                )
            }
            onReady(-1)
        } else {
            VpnManager.onError(message)
            stopEverything()
        }
    }

    private fun setLazyLaneState(
        engine: StartPlanner.LaneEngine,
        state: dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneState,
        reason: dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneReason =
            dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneReason.None,
        quiet: Boolean = false,
    ) {
        val now = System.currentTimeMillis()
        // Only a real state change restarts the since clock (the
        // Starting timeout measures from entering Starting); a
        // reason-only refresh keeps it.
        if (lazyLaneStates[engine.profileId] != state) lazyLaneSince[engine.profileId] = now
        lazyLaneStates[engine.profileId] = state
        lazyLaneReasons[engine.profileId] = reason
        dev.cluvex.zedsecure.core.PerAppLaneState.set(
            engine.profileId, state, reason, lazyLaneSince[engine.profileId] ?: now,
        )
        if (!quiet) {
            LogBus.append(
                "I/PerApp: lane ${engine.kind} (${engine.profileId}) -> $state ($reason)",
            )
        }
    }

    /**
     * Start per-app lane engines beside the main config. Eager mode
     * (lazy toggle off): sequential, a failure degrades that lane
     * alone and the rest still start.
     * Lazy mode (default): register and return immediately; each
     * engine starts on first use (foreground app via UsageStats
     * when granted, else first flow through the front) and stops
     * after ~3 min idle. Link/custom (raw) lanes are not engines:
     * they register eager via their injected lane inbound
     * ([registerRawLanes]) in both modes, raw-only sessions
     * included.
     */
    /**
     * Register raw/link lanes (no engine) as eager, routed via
     * the lane inbound injected into the main/front Xray config.
     * Without this they were invisible to the lazy watcher: their
     * first flow warned "no lazy engine registered" and nothing
     * proved the front's lane SOCKS port had a listener behind it
     * (verifyLaneInbounds checks that at core start). Idempotent
     * per session; cleared by stopLazyLaneWatcher.
     */
    private fun registerRawLanes() {
        perAppLanes.filter { it.rawInjected }.forEach { lane ->
            if (registeredRawLanes.put(lane.profileId, lane) == null) {
                dev.cluvex.zedsecure.core.PerAppLaneState.set(
                    lane.profileId,
                    dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneState.Eager,
                    dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneReason.Eager,
                    System.currentTimeMillis(),
                )
                LogBus.append(
                    "I/PerApp: raw lane registered profile=${lane.profileId} " +
                        "route=injected-inbound ${lane.inboundTag}@${lane.xrayPort} " +
                        "serverless=${lane.serverless} packages=${lane.packages} " +
                        "(eager, no lazy engine needed)",
                )
            }
        }
    }

    /**
     * Publish plan-time degraded lanes (same-engine clash with no
     * separate instance, duplicate engine, unresolvable profile,
     * engine-config failure): Failed/Degraded status + log, apps
     * blocked on the lane's blocked inbound. Main and other lanes
     * proceed; nothing here stops the start.
     */
    private fun registerDegradedLanes() {
        perAppLanes.filter { it.degraded }.forEach { lane ->
            dev.cluvex.zedsecure.core.PerAppLaneState.set(
                lane.profileId,
                dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneState.Failed,
                dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneReason.Degraded,
                System.currentTimeMillis(),
            )
            LogBus.append(
                "E/PerApp: degraded lane profile=${lane.profileId} " +
                    "reason=${lane.degradedReason} route=blocked-inbound " +
                    "${lane.inboundTag}@${lane.xrayPort} packages=${lane.packages} " +
                    "(assigned apps blocked, main and other lanes unaffected)",
            )
        }
    }

    private fun startLaneEngines(
        engines: List<StartPlanner.LaneEngine>,
        then: () -> Unit,
    ) {
        // Raw lanes register first, engine or not: a session with
        // only raw/serverless lanes still gets registration,
        // status and the flow listener below. Geph/Firefox main +
        // raw lane 8aa8 included: registration is main-kind
        // agnostic, the engine front carries its injected inbound.
        registerRawLanes()
        registerDegradedLanes()
        val settings = (application as dev.cluvex.zedsecure.ZedSecureApp).container
            .settingsRepository.settings.value
        if (engines.isEmpty()) {
            if (settings.perAppLazyLaneEngines &&
                (registeredRawLanes.isNotEmpty() || perAppLanes.any { it.degraded })
            ) {
                lazyLaneEngines = emptyList()
                startLazyLaneWatcher()
            }
            then()
            return
        }
        if (settings.perAppLazyLaneEngines) {
            lazyLaneEngines = engines
            val usageAccess = hasUsageAccess()
            engines.forEach {
                setLazyLaneState(
                    it,
                    dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneState.Waiting,
                    dev.cluvex.zedsecure.domain.config.LazyLanePolicy
                        .waitingReason(usageAccess),
                )
            }
            LogBus.append(
                "I/PerApp: lazy lane engines registered: " +
                    engines.joinToString { it.kind + "@" + it.port } +
                    " (waiting: " +
                    (if (usageAccess) "assigned app not opened yet"
                    else "no usage access, first flow or manual Start triggers") +
                    "; stop after ~3min idle)",
            )
            startLazyLaneWatcher()
            then()
            return
        }
        lazyLaneEngines = emptyList()
        startLaneEnginesEager(engines, then)
    }

    private fun startLaneEnginesEager(
        engines: List<StartPlanner.LaneEngine>,
        then: () -> Unit,
    ) {
        if (engines.isEmpty()) {
            then()
            return
        }
        val settings = (application as dev.cluvex.zedsecure.ZedSecureApp).container
            .settingsRepository.settings.value
        val first = engines.first()
        LogBus.append("I/PerApp: starting lane engine ${first.kind} on ${first.port}")
        startCrossOuter(
            first.kind, first.configJson, settings,
            preferredPort = first.port, laneInstance = true,
        ) { port ->
            if (port != first.port) {
                LogBus.append(
                    "E/PerApp: lane engine ${first.kind} came up on $port, expected ${first.port} " +
                        "(lane degraded blocked, main and other lanes unaffected)",
                )
                dev.cluvex.zedsecure.core.PerAppLaneState.set(
                    first.profileId,
                    dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneState.Failed,
                    dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneReason.Degraded,
                    System.currentTimeMillis(),
                )
                startLaneEnginesEager(engines.drop(1), then)
            } else {
                dev.cluvex.zedsecure.core.PerAppLaneState.set(
                    first.profileId,
                    dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneState.Eager,
                    dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneReason.Eager,
                    System.currentTimeMillis(),
                )
                startLaneEnginesEager(engines.drop(1), then)
            }
        }
    }

    /** Start one lazy lane engine now (triggered). Non-fatal. */
    private fun startLazyLaneEngine(engine: StartPlanner.LaneEngine, trigger: String) {
        val state = lazyLaneStates[engine.profileId]
            ?: dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneState.Waiting
        if (!dev.cluvex.zedsecure.domain.config.LazyLanePolicy.shouldStart(state)) return
        setLazyLaneState(
            engine,
            dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneState.Starting,
            dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneReason.Starting,
        )
        lazyLaneLastSeen[engine.profileId] = System.currentTimeMillis()
        LogBus.append("I/PerApp: lazy lane ${engine.kind} starting ($trigger)")
        val settings = SettingsRepository(this).settings.value
        startCrossOuter(
            engine.kind, engine.configJson, settings,
            preferredPort = engine.port, laneInstance = true,
        ) { port ->
            if (port == engine.port) {
                lazyLaneLastSeen[engine.profileId] = System.currentTimeMillis()
                setLazyLaneState(
                    engine,
                    dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneState.Running,
                    dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneReason.Running,
                )
            } else {
                LogBus.append(
                    "E/PerApp: lazy lane ${engine.kind} came up on $port, expected ${engine.port}",
                )
                setLazyLaneState(
                    engine,
                    dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneState.Failed,
                    dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneReason.StartFailed,
                )
            }
        }
    }

    /** Stop one lazy lane engine after idle. Main/other lanes and
     *  link lanes are untouched; assigned apps fail closed until
     *  the next trigger restarts it. */
    private fun stopLazyLaneEngine(
        engine: StartPlanner.LaneEngine,
        reason: dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneReason =
            dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneReason.IdleStopped,
    ) {
        setLazyLaneState(
            engine,
            dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneState.Stopped,
            reason,
        )
        LogBus.append("I/PerApp: lazy lane ${engine.kind} stopping ($reason)")
        // Lane slots only: stopping a lane must never stop the
        // main or a cross-chain side of the same kind.
        when (engine.kind) {
            VpnManager.KIND_AETHER -> {
                laneAether?.stop(); laneAether = null
                lanePsiphon?.stop(); lanePsiphon = null
            }
            VpnManager.KIND_LANTERN -> { laneLantern?.stop(); laneLantern = null }
            VpnManager.KIND_GEPH -> { laneGeph?.stop(); laneGeph = null }
            VpnManager.KIND_FIREFOX -> { laneFirefox?.shutdown(); laneFirefox = null }
            VpnManager.KIND_APPS_SCRIPT -> { laneAppsScript?.shutdown(); laneAppsScript = null }
            VpnManager.KIND_PSIPHON -> { lanePsiphon?.stop(); lanePsiphon = null }
            VpnManager.KIND_TOR -> { laneTor?.stop(); laneTor = null }
            VpnManager.KIND_SSH -> { laneSsh?.stop(); laneSsh = null }
            VpnManager.KIND_DNS_TUNNEL -> { laneDnsTunnel?.stop(); laneDnsTunnel = null }
            VpnManager.KIND_MASTERDNS -> { laneMasterDns?.stop(); laneMasterDns = null }
        }
    }

    /**
     * Lazy triggers + idle stop:
     *  - first flow: sing-box connection events from the front
     *    (package/outbound match), always available;
     *  - foreground app: UsageStats polling, only when the user
     *    granted usage access (starts the engine as the app opens,
     *    before its first flow). Without it we log once and rely
     *    on first-flow; traffic never leaks to main/direct either
     *    way, the first flow(s) just wait/fail until the engine is up.
     */
    private fun startLazyLaneWatcher() {
        // Manual control from the per-app screen: Start/Stop on the
        // status line, and the on-demand toggle applied live (OFF
        // starts every waiting engine now instead of only taking
        // effect on reconnect).
        val handler = object :
            dev.cluvex.zedsecure.core.PerAppLaneState.CommandHandler {
            override fun toggleLane(profileId: String): Boolean {
                val engine = lazyLaneEngines.firstOrNull { it.profileId == profileId }
                    ?: run {
                        val raw = registeredRawLanes[profileId]
                        val degraded = perAppLanes.firstOrNull {
                            it.profileId == profileId && it.degraded
                        }
                        if (raw != null) {
                            LogBus.append(
                                "I/PerApp: raw lane $profileId is eager via injected " +
                                    "inbound ${raw.inboundTag}@${raw.xrayPort}; nothing to toggle",
                            )
                        } else if (degraded != null) {
                            LogBus.append(
                                "W/PerApp: lane $profileId is degraded " +
                                    "(${degraded.degradedReason}); fix the assignment or " +
                                    "main config and reconnect, nothing to toggle live",
                            )
                        } else {
                            LogBus.append("W/PerApp: manual lane toggle for unknown lane $profileId")
                        }
                        return false
                    }
                val state = lazyLaneStates[engine.profileId]
                    ?: dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneState.Waiting
                return when {
                    dev.cluvex.zedsecure.domain.config.LazyLanePolicy.shouldStart(state) -> {
                        startLazyLaneEngine(engine, "manual start from per-app screen")
                        true
                    }
                    state == dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneState.Running -> {
                        stopLazyLaneEngine(
                            engine,
                            dev.cluvex.zedsecure.domain.config.LazyLanePolicy
                                .LaneReason.ManualStop,
                        )
                        true
                    }
                    else -> {
                        LogBus.append(
                            "I/PerApp: manual lane toggle ignored, ${engine.kind} is $state",
                        )
                        false
                    }
                }
            }

            override fun setLazyEnabled(enabled: Boolean): Boolean {
                // Raw-only session: lanes are eager/injected either
                // way, so the toggle applies trivially.
                if (lazyLaneEngines.isEmpty()) {
                    return registeredRawLanes.isNotEmpty() ||
                        perAppLanes.any { it.degraded }
                }
                if (!enabled) {
                    LogBus.append(
                        "I/PerApp: on-demand toggled OFF live; starting all waiting lane engines",
                    )
                    lazyLaneEngines.forEach { engine ->
                        val state = lazyLaneStates[engine.profileId]
                            ?: dev.cluvex.zedsecure.domain.config.LazyLanePolicy
                                .LaneState.Waiting
                        if (dev.cluvex.zedsecure.domain.config.LazyLanePolicy
                                .shouldStart(state)
                        ) {
                            startLazyLaneEngine(engine, "on-demand toggled off")
                        }
                    }
                } else {
                    LogBus.append(
                        "I/PerApp: on-demand toggled ON live; running lanes stop " +
                            "after ~3min idle, waiting lanes start on first use",
                    )
                }
                return true
            }
        }
        lazyLaneCommandHandler = handler
        dev.cluvex.zedsecure.core.PerAppLaneState.commandHandler = handler
        SingBoxEngine.connectionListener = { app, outbound ->
            val now = System.currentTimeMillis()
            perAppLanes.forEach { lane ->
                if (!dev.cluvex.zedsecure.domain.config.LazyLanePolicy
                        .matchesConnection(lane, app, outbound)
                ) {
                    return@forEach
                }
                val engine = lazyLaneEngines.firstOrNull { it.profileId == lane.profileId }
                if (engine == null) {
                    val raw = registeredRawLanes[lane.profileId]
                        ?: lane.takeIf { it.rawInjected }
                    if (raw != null) {
                        // Registered raw/serverless lane: routed via
                        // its injected inbound, no lazy engine
                        // exists or is needed. Log once, never warn.
                        if (!lazyLaneWarnedNoEngine.add(lane.profileId)) return@forEach
                        LogBus.append(
                            "I/PerApp: flow for raw lane ${lane.profileId} (app=$app " +
                                "outbound=$outbound) routed via injected inbound " +
                                "${raw.inboundTag}@${raw.xrayPort} (registered, eager)",
                        )
                        return@forEach
                    }
                    if (lane.degraded) {
                        // Degraded lane: blocked by design, log
                        // once with the reason, never a bug warn.
                        if (!lazyLaneWarnedNoEngine.add(lane.profileId)) return@forEach
                        LogBus.append(
                            "W/PerApp: flow for degraded lane ${lane.profileId} (app=$app " +
                                "outbound=$outbound) blocked reason=${lane.degradedReason}",
                        )
                        return@forEach
                    }
                    // Neither engine nor raw registration: a real
                    // registration bug; warn once per profile.
                    if (!lazyLaneWarnedNoEngine.add(lane.profileId)) return@forEach
                    LogBus.append(
                        "W/PerApp: flow for lane ${lane.profileId} (app=$app " +
                            "outbound=$outbound) but no lazy engine registered",
                    )
                    return@forEach
                }
                lazyLaneLastSeen[engine.profileId] = now
                startLazyLaneEngine(engine, "first flow from $app")
            }
        }
        SingBoxEngine.watchConnectionsForLazy(true)
        lazyLaneJob?.cancel()
        lazyLaneJob = scope.launch {
            var usageLogged = false
            while (isActive) {
                delay(LAZY_LANE_POLL_MS)
                if (lazyLaneEngines.isEmpty()) break
                val usageAccess = hasUsageAccess()
                if (!usageAccess && !usageLogged) {
                    usageLogged = true
                    LogBus.append(
                        "I/PerApp: usage access not granted; lazy lanes start on " +
                            "first flow or manual Start instead of app open (grant " +
                            "usage access in Android settings for earlier start)",
                    )
                }
                if (usageAccess) usageLogged = false
                val foreground = if (usageAccess) foregroundPackage() else null
                if (foreground != null) lazyForegroundPackage = foreground
                val now = System.currentTimeMillis()
                lazyLaneEngines.forEach { engine ->
                    val lane = perAppLanes.firstOrNull { it.profileId == engine.profileId }
                    val isForeground = lane != null &&
                        lazyForegroundPackage in lane.packages
                    if (isForeground) {
                        lazyLaneLastSeen[engine.profileId] = now
                        startLazyLaneEngine(engine, "app opened: $lazyForegroundPackage")
                    }
                    val state = lazyLaneStates[engine.profileId]
                        ?: dev.cluvex.zedsecure.domain.config.LazyLanePolicy.LaneState.Waiting
                    // Waiting reason tracks live usage-access state, so
                    // granting/revoking it updates the screen instead of
                    // leaving a stale explanation.
                    if (state == dev.cluvex.zedsecure.domain.config.LazyLanePolicy
                            .LaneState.Waiting
                    ) {
                        val reason = dev.cluvex.zedsecure.domain.config.LazyLanePolicy
                            .waitingReason(usageAccess)
                        if (lazyLaneReasons[engine.profileId] != reason) {
                            setLazyLaneState(engine, state, reason)
                        }
                    }
                    // Never "starting" forever: a hung engine start
                    // becomes Failed with a retry affordance.
                    if (dev.cluvex.zedsecure.domain.config.LazyLanePolicy.startTimedOut(
                            state, lazyLaneSince[engine.profileId] ?: 0L, now,
                        )
                    ) {
                        LogBus.append(
                            "E/PerApp: lazy lane ${engine.kind} start timed out after " +
                                "${dev.cluvex.zedsecure.domain.config.LazyLanePolicy.START_TIMEOUT_MS / 1000}s; " +
                                "marking failed (tap Retry, assigned apps stay blocked)",
                        )
                        setLazyLaneState(
                            engine,
                            dev.cluvex.zedsecure.domain.config.LazyLanePolicy
                                .LaneState.Failed,
                            dev.cluvex.zedsecure.domain.config.LazyLanePolicy
                                .LaneReason.StartTimeout,
                        )
                    }
                    // Idle-stop only while on-demand is still ON:
                    // toggling it OFF live started these engines
                    // eagerly, they must not be stopped 3min later.
                    val lazyStillOn = (application as dev.cluvex.zedsecure.ZedSecureApp)
                        .container.settingsRepository.settings.value.perAppLazyLaneEngines
                    if (lazyStillOn &&
                        dev.cluvex.zedsecure.domain.config.LazyLanePolicy.shouldStop(
                            state,
                            lazyLaneLastSeen[engine.profileId] ?: 0L,
                            now,
                            isForeground,
                        )
                    ) {
                        stopLazyLaneEngine(engine)
                    }
                }
            }
        }
    }

    private fun stopLazyLaneWatcher() {
        lazyLaneJob?.cancel()
        lazyLaneJob = null
        SingBoxEngine.connectionListener = null
        SingBoxEngine.watchConnectionsForLazy(false)
        if (dev.cluvex.zedsecure.core.PerAppLaneState.commandHandler ===
            lazyLaneCommandHandler
        ) {
            dev.cluvex.zedsecure.core.PerAppLaneState.commandHandler = null
        }
        lazyLaneCommandHandler = null
        lazyLaneEngines = emptyList()
        registeredRawLanes.clear()
        lazyLaneStates.clear()
        lazyLaneLastSeen.clear()
        lazyLaneSince.clear()
        lazyLaneReasons.clear()
        lazyLaneWarnedNoEngine.clear()
        dev.cluvex.zedsecure.core.PerAppLaneState.clear()
    }

    /** Usage-access permission, checked separately from the
     *  foreground lookup so "no permission" and "no recent app" are
     *  never conflated in the waiting reason / logs. */
    private fun hasUsageAccess(): Boolean {
        val appOps = getSystemService(android.app.AppOpsManager::class.java) ?: return false
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            appOps.unsafeCheckOpNoThrow(
                android.app.AppOpsManager.OPSTR_GET_USAGE_STATS,
                android.os.Process.myUid(),
                packageName,
            )
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(
                android.app.AppOpsManager.OPSTR_GET_USAGE_STATS,
                android.os.Process.myUid(),
                packageName,
            )
        }
        return mode == android.app.AppOpsManager.MODE_ALLOWED
    }

    /** Foreground package via UsageStats; caller checked
     *  [hasUsageAccess]. Null when no app resumed recently. */
    private fun foregroundPackage(): String? {
        val usage = getSystemService(android.app.usage.UsageStatsManager::class.java)
            ?: return null
        val now = System.currentTimeMillis()
        val events = usage.queryEvents(now - LAZY_LANE_POLL_MS * 4, now)
        val event = android.app.usage.UsageEvents.Event()
        var foreground: String? = null
        while (events.hasNextEvent()) {
            events.getNextEvent(event)
            if (event.eventType == android.app.usage.UsageEvents.Event.ACTIVITY_RESUMED) {
                foreground = event.packageName
            }
        }
        return foreground ?: lazyForegroundPackage.takeIf { it.isNotBlank() }
    }

    private fun startCrossChain(
        wrapper: String,
        descriptor: ParcelFileDescriptor,
        tunMtu: Int,
        settings: AppSettings,
    ) {
        val parsed = runCatching { JSONObject(wrapper) }.getOrNull()
        if (parsed == null) {
            VpnManager.onError(getString(R.string.config_invalid)); stopEverything(); return
        }
        val innerKind = parsed.optString("innerKind")
        val outerKind = parsed.optString("outerKind")
        val innerConfig = parsed.optString("inner")
        val outerConfig = parsed.optString("outer")
        crossInnerKind = innerKind
        crossOuterKind = outerKind
        Log.i(TAG, "cross chain: $innerKind through $outerKind")

        startCrossOuter(outerKind, outerConfig, settings) { carrierPort ->
            if (carrierPort <= 0) {
                VpnManager.onError(getString(R.string.crosschain_outer_failed))
                stopEverything()
            } else {
                Log.i(TAG, "cross chain: carrier up on $carrierPort")
                startCrossInner(innerKind, innerConfig, carrierPort, descriptor, tunMtu, settings)
            }
        }
    }

    private fun startCrossOuter(
        outerKind: String,
        config: String,
        settings: AppSettings,
        preferredPort: Int = 0,
        laneInstance: Boolean = false,
        onReady: (Int) -> Unit,
    ) {
        when (outerKind) {
            VpnManager.KIND_PSIPHON -> {
                val bridged = java.util.concurrent.atomic.AtomicBoolean(false)
                val socks = java.util.concurrent.atomic.AtomicInteger(LocalPorts.PSIPHON_SOCKS)
                val c = PsiphonController(
                    service = this,
                    configJson = config,
                    onSocksPort = { port -> socks.set(port) },

                    onEstablished = {
                        if (bridged.compareAndSet(false, true)) onReady(socks.get())
                    },
                    onStopped = { reason ->
                        if (laneInstance || isLazyLaneKind(VpnManager.KIND_PSIPHON)) {
                            LogBus.append("I/PerApp: psiphon lane stopped: $reason")
                        } else onTunnelFailed(reason)
                    },
                )
                if (laneInstance) lanePsiphon = c else outerPsiphon = c
                if (!c.start()) {
                    if (laneInstance) {
                        laneEngineStartFailed(
                            outer = true, VpnManager.KIND_PSIPHON,
                            getString(R.string.crosschain_outer_failed), onReady, lane = true,
                        )
                    } else onReady(-1)
                }
            }
            VpnManager.KIND_TOR -> {
                val bridged = java.util.concurrent.atomic.AtomicBoolean(false)
                val torPort = if (preferredPort > 0) preferredPort
                    else LocalPortPicker.pick(LocalPorts.TOR_SOCKS)
                val c = dev.cluvex.zedsecure.core.tor.TorController(
                    context = this,
                    settings = settings,
                    onBootstrapped = {
                        if (bridged.compareAndSet(false, true)) onReady(torPort)
                    },
                    onProgress = { pct -> LogBus.append("I/Tor bootstrap $pct%") },
                    onStopped = { reason ->
                        if (laneInstance || isLazyLaneKind(VpnManager.KIND_TOR)) {
                            LogBus.append("I/PerApp: tor lane stopped: $reason")
                        } else onTunnelFailed(reason)
                    },
                    socksPort = torPort,
                    instanceTag = if (laneInstance) "lane" else "",
                )
                if (laneInstance) laneTor = c else outerTor = c
                if (!c.start()) {
                    if (laneInstance) {
                        laneEngineStartFailed(
                            outer = true, VpnManager.KIND_TOR,
                            getString(R.string.crosschain_outer_failed), onReady, lane = true,
                        )
                    } else onReady(-1)
                } else {
                    armTorBootstrapDeadline(bridged, lane = laneInstance) {
                        laneEngineStartFailed(
                            outer = true, VpnManager.KIND_TOR,
                            getString(R.string.tor_bootstrap_timeout), onReady, lane = true,
                        )
                    }
                }
            }
            VpnManager.KIND_SSH -> {
                val p = runCatching {
                    kotlinx.serialization.json.Json.decodeFromString(
                        dev.cluvex.zedsecure.domain.config.SshProfile.serializer(), config,
                    )
                }.getOrNull() ?: run {
                    if (laneInstance) {
                        laneEngineStartFailed(
                            outer = true, VpnManager.KIND_SSH,
                            getString(R.string.config_invalid), onReady, lane = true,
                        )
                    } else onReady(-1)
                    return
                }
                scope.launch {
                    val c = SshController(
                        profile = p,
                        cipher = settings.sshCipher,
                        compression = settings.sshCompression,
                        listenPort = if (preferredPort > 0) preferredPort else LocalPorts.SSH,
                        maxListenPort = if (preferredPort > 0) preferredPort else LocalPorts.SSH_MAX,
                    )
                    if (laneInstance) laneSsh = c else outerSsh = c
                    val port = c.start()
                    if (port > 0) {
                        onReady(port)
                    } else {
                        laneEngineStartFailed(
                            outer = true, VpnManager.KIND_SSH,
                            engineFailed(R.string.crosschain_outer_failed, c.lastError),
                            onReady, lane = laneInstance,
                        )
                    }
                }
            }
            VpnManager.KIND_AETHER -> startAetherEngine(config, upstreamPort = null, tcpOnlyUpstream = false, outer = true, preferredPort = preferredPort, instanceTag = if (laneInstance) "lane" else "", laneInstance = laneInstance, onReady = onReady)
            VpnManager.KIND_LANTERN -> startLanternEngine(outer = true, serverTag = lanternTagOf(config), preferredPort = preferredPort, instanceTag = if (laneInstance) "lane" else "", laneInstance = laneInstance, onReady = onReady)
            VpnManager.KIND_GEPH -> startGephEngine(outer = true, configJson = config, preferredPort = preferredPort, instanceTag = if (laneInstance) "lane" else "", laneInstance = laneInstance, onReady = onReady)
            VpnManager.KIND_FIREFOX -> startFirefoxEngine(outer = true, configJson = config, upstreamPort = null, preferredPort = preferredPort, laneInstance = laneInstance, onReady = onReady)
            VpnManager.KIND_APPS_SCRIPT -> startAppsScriptEngine(outer = true, configJson = config, preferredPort = preferredPort, laneInstance = laneInstance, onReady = onReady)
            VpnManager.KIND_DNS_TUNNEL -> {
                val p = runCatching {
                    kotlinx.serialization.json.Json.decodeFromString(
                        dev.cluvex.zedsecure.domain.config.DnsTunnelProfile.serializer(), config,
                    )
                }.getOrNull() ?: run {
                    if (laneInstance) {
                        laneEngineStartFailed(
                            outer = true, VpnManager.KIND_DNS_TUNNEL,
                            getString(R.string.config_invalid), onReady, lane = true,
                        )
                    } else onReady(-1)
                    return
                }
                scope.launch {
                    val c = DnsTunnelController(
                        p,
                        listenPort = if (preferredPort > 0) preferredPort else LocalPorts.DNS_TUNNEL,
                        maxListenPort = if (preferredPort > 0) preferredPort else LocalPorts.DNS_TUNNEL_MAX,
                        nativeLibDir = java.io.File(applicationInfo.nativeLibraryDir),
                        // Lane work dir separate from main/chain.
                        workDir = java.io.File(
                            filesDir, if (laneInstance) "dnscore-lane" else "dnscore",
                        ),
                    )
                    if (laneInstance) laneDnsTunnel = c else outerDnsTunnel = c
                    val port = c.start()
                    if (port > 0) onReady(port)
                    else laneEngineStartFailed(
                        outer = true, VpnManager.KIND_DNS_TUNNEL,
                        engineFailed(R.string.crosschain_outer_failed, c.lastError),
                        onReady, lane = laneInstance,
                    )
                }
            }

            VpnManager.KIND_MASTERDNS -> {
                val profile = runCatching {
                    kotlinx.serialization.json.Json.decodeFromString(
                        dev.cluvex.zedsecure.domain.config.MasterDnsProfile.serializer(), config,
                    )
                }.getOrNull() ?: run {
                    if (laneInstance) {
                        laneEngineStartFailed(
                            outer = true, VpnManager.KIND_MASTERDNS,
                            getString(R.string.config_invalid), onReady, lane = true,
                        )
                    } else onReady(-1)
                    return
                }
                scope.launch {
                    val c = MasterDnsController(
                        profile, filesDir,
                        listenPort = if (preferredPort > 0) preferredPort else LocalPorts.MASTER_DNS,
                        maxListenPort = if (preferredPort > 0) preferredPort else LocalPorts.MASTER_DNS_MAX,
                    )
                    if (laneInstance) laneMasterDns = c else outerMasterDns = c
                    val port = c.startWithAutoMethod(
                        MASTERDNS_IDLE_TIMEOUT_MS, MASTERDNS_MAX_WAIT_MS,
                    )
                    if (port > 0) {
                        onReady(port)
                    } else if (!c.stopped) {
                        laneEngineStartFailed(
                            outer = true, VpnManager.KIND_MASTERDNS,
                            masterDnsError(c), onReady, lane = laneInstance,
                        )
                    } else {
                        onReady(-1)
                    }
                }
            }
            else -> {
                val carrierPort = LocalPortPicker.pick(LocalPorts.CHAIN_CARRIER)
                val carrier = XrayJsonBuilder.withSocksPort(config, LocalPorts.XRAY_SOCKS, carrierPort)
                val onFront = crossInnerKind !in ENGINE_INNERS
                carrierOnFront = onFront
                val started = if (onFront) FrontCore.start(this, carrier) else XrayController.start(carrier)
                if (!started) {
                    VpnManager.onError(coreStartError(if (onFront) FrontCore.lastError else XrayController.lastError))
                    onReady(-1)
                } else {
                    onReady(carrierPort)
                }
            }
        }
    }

    private fun startCrossInner(
        innerKind: String,
        config: String,
        carrierPort: Int,
        descriptor: ParcelFileDescriptor,
        tunMtu: Int,
        settings: AppSettings,
    ) {
        when (innerKind) {
            VpnManager.KIND_AETHER -> startAetherEngine(
                config,
                upstreamPort = carrierPort,
                tcpOnlyUpstream = crossOuterKind == VpnManager.KIND_TOR || crossOuterKind == VpnManager.KIND_PSIPHON ||
                    crossOuterKind == VpnManager.KIND_LANTERN || crossOuterKind == VpnManager.KIND_GEPH ||
                    crossOuterKind == VpnManager.KIND_FIREFOX ||
                    crossOuterKind == VpnManager.KIND_APPS_SCRIPT,
                outer = false,
            ) { port -> bridgeEngine(descriptor, port, tunMtu, udp = true) }
            VpnManager.KIND_FIREFOX -> startFirefoxEngine(
                outer = false,
                configJson = config,
                upstreamPort = carrierPort,
            ) { port ->
                // Firefox is TCP-only: the front blocks UDP outright
                // (udp = false), it never leaks around the tunnel.
                bridgeEngine(descriptor, port, tunMtu, udp = false)
            }
            VpnManager.KIND_DNS_TUNNEL -> {
                val p = runCatching {
                    kotlinx.serialization.json.Json.decodeFromString(
                        dev.cluvex.zedsecure.domain.config.DnsTunnelProfile.serializer(), config,
                    )
                }.getOrNull()
                if (p == null) { VpnManager.onError(getString(R.string.config_invalid)); stopEverything(); return }
                scope.launch {
                    val c = DnsTunnelController(
                        p,
                        listenPort = LocalPorts.DNS_TUNNEL,
                        maxListenPort = LocalPorts.DNS_TUNNEL_MAX,
                        nativeLibDir = java.io.File(applicationInfo.nativeLibraryDir),
                        workDir = java.io.File(filesDir, "dnscore"),
                        upstreamSocks = "127.0.0.1:$carrierPort",
                        upstreamSocksUser = "",
                        upstreamSocksPass = "",
                    )
                    dnsTunnel = c
                    bridgeEngine(descriptor, c.start(), tunMtu)
                }
            }
            VpnManager.KIND_SSH -> {
                val p = runCatching {
                    kotlinx.serialization.json.Json.decodeFromString(
                        dev.cluvex.zedsecure.domain.config.SshProfile.serializer(), config,
                    )
                }.getOrNull()
                if (p == null) { VpnManager.onError(getString(R.string.config_invalid)); stopEverything(); return }
                scope.launch {
                    val c = SshController(
                        profile = p,
                        cipher = settings.sshCipher,
                        compression = settings.sshCompression,
                        listenPort = LocalPorts.SSH_OVER_DNS,
                        maxListenPort = LocalPorts.SSH_OVER_DNS_MAX,
                        proxySocksHost = "127.0.0.1",
                        proxySocksPort = carrierPort,
                    )
                    ssh = c
                    val port = c.start()
                    if (port > 0) {
                        bridgeEngine(descriptor, port, tunMtu)
                    } else {
                        VpnManager.onError(engineFailed(R.string.crosschain_inner_failed, c.lastError))
                        stopEverything()
                    }
                }
            }
            VpnManager.KIND_TOR -> {
                val bridged = java.util.concurrent.atomic.AtomicBoolean(false)
                val torPort = LocalPortPicker.pick(LocalPorts.TOR_SOCKS, setOf(carrierPort))
                val c = dev.cluvex.zedsecure.core.tor.TorController(
                    context = this,
                    settings = settings,
                    onBootstrapped = {
                        if (bridged.compareAndSet(false, true)) bridgeEngine(descriptor, torPort, tunMtu, onion = true)
                    },
                    onProgress = { pct -> LogBus.append("I/Tor bootstrap $pct%") },
                    onStopped = { reason -> onTunnelFailed(reason) },
                    upstreamSocksPort = carrierPort,
                    socksPort = torPort,
                )
                tor = c
                if (!c.start()) stopEverything() else armTorBootstrapDeadline(bridged)
            }
            VpnManager.KIND_PSIPHON -> {
                val patched = runCatching {
                    dev.cluvex.zedsecure.domain.config.PsiphonConfigBuilder
                        .withUpstreamProxy(config, carrierPort)
                }.getOrNull()
                if (patched == null) { VpnManager.onError(getString(R.string.config_invalid)); stopEverything(); return }
                val bridged = java.util.concurrent.atomic.AtomicBoolean(false)
                val socks = java.util.concurrent.atomic.AtomicInteger(LocalPorts.PSIPHON_SOCKS)
                val c = PsiphonController(
                    service = this,
                    configJson = patched,
                    onSocksPort = { port -> socks.set(port) },
                    onEstablished = {
                        if (bridged.compareAndSet(false, true)) bridgeEngine(descriptor, socks.get(), tunMtu)
                    },
                    onStopped = { reason -> onTunnelFailed(reason) },
                )
                psiphon = c
                if (!c.start()) stopEverything()
            }

            else -> {
                val patched = runCatching {
                    dev.cluvex.zedsecure.domain.config.XrayJsonBuilder
                        .withCarrierProxy(config, carrierPort)
                }.getOrNull()
                if (patched == null) {
                    VpnManager.onError(getString(R.string.config_invalid)); stopEverything(); return
                }
                val port = freePairFor(localProxyPort)
                if (!XrayController.start(ported(patched, port))) {
                    VpnManager.onError(coreStartError()); stopEverything(); return
                }

                if (perAppLanes.isNotEmpty()) {
                    startPerAppFront(port, settings, descriptor)
                } else if (bridge(descriptor, port, tunMtu, pipeline = true)) {
                    VpnManager.activeSocksPort = port
                    finishConnected()
                } else {
                    stopEverything()
                }
            }
        }
    }

    companion object {
        private const val TAG = "ZedVpnService"

        private val ENGINE_INNERS = setOf(
            VpnManager.KIND_DNS_TUNNEL, VpnManager.KIND_SSH, VpnManager.KIND_TOR, VpnManager.KIND_PSIPHON,
            VpnManager.KIND_AETHER, VpnManager.KIND_FIREFOX,
        )

        /** DoT + FCM: rejected fast on the Firefox path (see bridgeEngine). */
        private const val FIREFOX_BLOCKED_PORTS = "853,5228-5230"

        private const val ZEPTUN_PROOF_MS = 6_000L

        private const val TEARDOWN_WAIT_MS = 15_000L

        @Volatile private var current: ZedVpnService? = null

        private const val SLOW_TEARDOWN_MS = 3_000L
        private const val PORT_WAIT_MS = 4_000L
        private const val PORT_RETRY_MS = 200L

        private const val NETWORK_SETTLE_MS = 1_500L
        private const val SWAP_POLL_MS = 100L
        private const val SWAP_RETRY_MS = 1_000L
        private const val RETRY_FIRST_MS = 3_000L
        private const val RECONNECT_ATTEMPT_MS = 150_000L
        private const val STALE_ATTEMPT_MS = 8_000L
        private const val RETRY_MAX_MS = 60_000L


        private const val LAZY_LANE_POLL_MS = 5_000L

        private const val MASTERDNS_IDLE_TIMEOUT_MS = 90_000L

        private const val MASTERDNS_MAX_WAIT_MS = 300_000L

        private const val TOR_BOOTSTRAP_TIMEOUT_MS = 120_000L

        private const val RAKHSH_READY_BUDGET_MS = 60_000L

        private const val SNISPOOF_PORT = LocalPorts.SNI_SPOOF
        private const val MTU = 1500

        private val LAN_BYPASS_ROUTES = listOf(
            "0.0.0.0/5", "8.0.0.0/7", "11.0.0.0/8", "12.0.0.0/6", "16.0.0.0/4",
            "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/3", "160.0.0.0/5", "168.0.0.0/6",
            "172.0.0.0/12", "172.32.0.0/11", "172.64.0.0/10", "172.128.0.0/9", "173.0.0.0/8",
            "174.0.0.0/7", "176.0.0.0/4", "192.0.0.0/9", "192.128.0.0/11", "192.160.0.0/13",
            "192.169.0.0/16", "192.170.0.0/15", "192.172.0.0/14", "192.176.0.0/12",
            "192.192.0.0/10", "193.0.0.0/8", "194.0.0.0/7", "196.0.0.0/6", "200.0.0.0/5",
            "208.0.0.0/4", "240.0.0.0/4",
        )
    }
}

/**
 * JNI bridge to the embedded Rakhsh entry (librakhsh_jni.so, built
 * from native/rakhsh-jni by tools/get-cores.sh, arm64 only). The
 * native side keeps one runtime: [start] returns 0 when it started,
 * a negative code when it refused (already running, bad config path),
 * and [LOAD_FAILED] when the library is absent/unloadable on this
 * device, which the planner/service report as "core unavailable".
 */
object RakhshNativeBridge {
    const val LOAD_FAILED = -100

    @Volatile private var loaded: Boolean? = null

    fun isSupported(context: Context): Boolean =
        java.io.File(context.applicationInfo.nativeLibraryDir, "librakhsh_jni.so")
            .let { it.isFile && it.canExecute() }

    private fun ensureLoaded(): Boolean {
        loaded?.let { return it }
        val ok = runCatching { System.loadLibrary("rakhsh_jni") }.isSuccess
        loaded = ok
        return ok
    }

    /** 0 = entry runtime started, negative = failure. */
    fun start(configPath: String): Int =
        if (!ensureLoaded()) LOAD_FAILED
        else runCatching { nativeStart(configPath) }.getOrDefault(LOAD_FAILED)

    fun stop() {
        if (loaded == true) runCatching { nativeStop() }
    }

    private external fun nativeStart(configPath: String): Int

    private external fun nativeStop(): Int
}

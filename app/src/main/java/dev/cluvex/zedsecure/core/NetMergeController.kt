package dev.cluvex.zedsecure.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Handler
import android.os.HandlerThread
import dev.cluvex.zedsecure.domain.config.NetMergeWeights
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.random.Random

/**
 * Net-merge balancer (v18): pure-Kotlin equivalent of the
 * net-merge/android approach (MIT), without its Go/gVisor core.
 *
 * How it works:
 *  - ConnectivityManager.requestNetwork for Wi-Fi, cellular and
 *    ethernet separately. A request keeps that network up even
 *    when it is not the default, so Wi-Fi + mobile data stay
 *    connected at the same time instead of Android parking the
 *    cellular radio while Wi-Fi is default.
 *  - A loopback SOCKS5 server (TCP CONNECT + UDP ASSOCIATE).
 *    The chosen config's proxy outbounds dial through it
 *    (NetMergeConfig dialerProxy/detour), so every connection
 *    the config opens lands here first.
 *  - Each CONNECT/ASSOCIATE picks ONE network, weighted by
 *    linkDownstreamBandwidthKbps (floor weight, or even split),
 *    then pins the outgoing socket to it with
 *    Network.bindSocket() before connect, and relays both ways
 *    with per-network byte counters.
 *
 * Honest limit: this is per-connection load balancing, NOT
 * bonding. A single connection rides a single network start to
 * finish; only several parallel connections aggregate. Mux is
 * stripped from the merged config (NetMergeConfig) because mux
 * would collapse streams onto one connection = one network.
 *
 * Proof on device: log lines I/NetMerge stage=start|networks|
 * pick|stats|stop carry per-network picks and bytes, mirrored
 * into NetMergeState for the home card.
 */
object NetMergeController {
    private const val TAG = "NetMerge"

    private val KINDS = listOf(
        "wifi" to NetworkCapabilities.TRANSPORT_WIFI,
        "cellular" to NetworkCapabilities.TRANSPORT_CELLULAR,
        "ethernet" to NetworkCapabilities.TRANSPORT_ETHERNET,
    )

    private class NetEntry(
        val kind: String,
        @Volatile var network: Network? = null,
        @Volatile var downKbps: Int = 0,
        @Volatile var validated: Boolean = false,
        @Volatile var dns: List<String> = emptyList(),
        @Volatile var subnets: List<String> = emptyList(),
        @Volatile var hasV4: Boolean = true,
        @Volatile var hasV6: Boolean = false,
    ) {
        val picks = AtomicLong(0)
        val bytesUp = AtomicLong(0)
        val bytesDown = AtomicLong(0)
        val present: Boolean get() = network != null
    }

    private val entries = KINDS.map { (kind, _) -> NetEntry(kind) }
    private val callbacks = ConcurrentHashMap<String, ConnectivityManager.NetworkCallback>()
    private val running = AtomicBoolean(false)
    private val openSockets = ConcurrentHashMap.newKeySet<Socket>()
    private val openDatagrams = ConcurrentHashMap.newKeySet<DatagramSocket>()

    @Volatile private var server: ServerSocket? = null
    // Real net-merge Go Balancer process (libnetmerge.so); 0 = Kotlin fallback.
    @Volatile private var goProcess: Process? = null
    @Volatile private var goPort: Int = 0
    @Volatile private var goStdin: java.io.BufferedWriter? = null
    @Volatile private var splitEvenly = false
    @Volatile private var protectSocket: ((Socket) -> Boolean)? = null
    @Volatile private var protectDatagram: ((DatagramSocket) -> Boolean)? = null
    private var handlerThread: HandlerThread? = null
    private var statsThread: Thread? = null
    private val pool = Executors.newCachedThreadPool { r ->
        Thread(r, "zed-netmerge").apply { isDaemon = true }
    }

    val isRunning: Boolean get() = running.get()
    val port: Int get() = if (goPort != 0) goPort else server?.localPort ?: 0

    /** Live requested networks by kind, for the IP/ISP probe. */
    fun networksByKind(): Map<String, Network> =
        entries.mapNotNull { e -> e.network?.let { e.kind to it } }.toMap()

    /**
     * Start the balancer. Returns the loopback SOCKS port, or -1
     * when it could not start (caller then connects unmerged and
     * logs it — never silently pretend merging is on).
     * [protect] must be VpnService.protect so pinned sockets can
     * never loop into our own TUN in per-app include mode.
     */
    @Synchronized
    fun start(
        context: Context,
        splitEvenly: Boolean,
        protect: (Socket) -> Boolean,
        protectUdp: (DatagramSocket) -> Boolean,
    ): Int {
        if (running.get()) {
            this.splitEvenly = splitEvenly
            protectSocket = protect
            protectDatagram = protectUdp
            LogBus.append("I/NetMerge: stage=start already running port=$port splitEvenly=$splitEvenly")
            return port
        }
        this.splitEvenly = splitEvenly
        protectSocket = protect
        protectDatagram = protectUdp
        entries.forEach {
            it.network = null; it.downKbps = 0; it.validated = false
            it.picks.set(0); it.bytesUp.set(0); it.bytesDown.set(0)
        }
        val cm = context.getSystemService(ConnectivityManager::class.java)
        if (cm == null) {
            LogBus.append("E/NetMerge: stage=start failed: no ConnectivityManager")
            return -1
        }
        val go = startGoCore(context)
        val srv = if (go > 0) null else runCatching {
            ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
            }
        }.getOrElse {
            LogBus.append("E/NetMerge: stage=start failed: cannot bind loopback SOCKS: ${it.message}")
            return -1
        }
        server = srv
        running.set(true)

        val thread = HandlerThread("zed-netmerge-nets").apply { start() }
        handlerThread = thread
        val handler = Handler(thread.looper)
        for ((kind, transport) in KINDS) {
            val request = NetworkRequest.Builder()
                .addTransportType(transport)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            val callback = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    entry(kind).network = network
                    cm.getNetworkCapabilities(network)?.let { updateCaps(kind, it, cm, network) }
                    logNetworks("available $kind")
                    publish()
                }

                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                    entry(kind).network = network
                    updateCaps(kind, caps, cm, network)
                    publish()
                }

                override fun onLost(network: Network) {
                    val e = entry(kind)
                    if (e.network == network) {
                        e.network = null; e.downKbps = 0; e.validated = false
                    }
                    logNetworks("lost $kind")
                    publish()
                }

                override fun onUnavailable() {
                    logNetworks("unavailable $kind")
                }
            }
            callbacks[kind] = callback
            // requestNetwork (not registerNetworkCallback): the
            // request is what keeps cellular up beside Wi-Fi.
            runCatching { cm.requestNetwork(request, callback, handler) }
                .onFailure {
                    LogBus.append("W/NetMerge: stage=networks requestNetwork($kind) failed: ${it.message}")
                    callbacks.remove(kind)
                }
        }

        if (srv != null) pool.execute {
            while (running.get()) {
                val client = runCatching { srv.accept() }.getOrNull() ?: break
                pool.execute { handleClient(client) }
            }
        }
        statsThread = Thread({
            while (running.get()) {
                runCatching { Thread.sleep(STATS_INTERVAL_MS) }
                if (running.get()) {
                    logStats()
                    publish()
                }
            }
        }, "zed-netmerge-stats").apply { isDaemon = true; start() }

        LogBus.append(
            "I/NetMerge: stage=start port=$port engine=${if (goPort != 0) "go-balancer" else "kotlin-fallback"} splitEvenly=$splitEvenly " +
                "per-connection load balance (not bonding: one connection = one network; " +
                "aggregate only with parallel connections; mux stripped)",
        )
        publish()
        return port
    }

    /** Launch the vendored net-merge Go core; returns its SOCKS port or 0. */
    private fun startGoCore(context: Context): Int {
        val bin = java.io.File(context.applicationInfo.nativeLibraryDir, "libnetmerge.so")
        if (!bin.exists()) {
            LogBus.append("W/NetMerge: stage=go-core libnetmerge.so missing, kotlin fallback")
            return 0
        }
        return runCatching {
            val proc = ProcessBuilder(bin.absolutePath).redirectErrorStream(true).start()
            val reader = proc.inputStream.bufferedReader()
            val first = java.util.concurrent.Executors.newSingleThreadExecutor().submit<String?> {
                reader.readLine()
            }.get(5, java.util.concurrent.TimeUnit.SECONDS)
            val p = first?.removePrefix("PORT ")?.trim()?.toIntOrNull() ?: 0
            if (p <= 0) {
                LogBus.append("W/NetMerge: stage=go-core bad start line: $first, kotlin fallback")
                proc.destroy()
                return@runCatching 0
            }
            goProcess = proc
            goPort = p
            goStdin = proc.outputStream.bufferedWriter()
            pool.execute {
                runCatching {
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (line.startsWith("STATS ")) applyGoStats(line.removePrefix("STATS "))
                        else LogBus.append("I/NetMerge: stage=go-core $line")
                    }
                }
                if (running.get() && goProcess === proc) {
                    LogBus.append("E/NetMerge: stage=go-core exited; restart merge to fall back")
                    goPort = 0
                }
            }
            LogBus.append("I/NetMerge: stage=go-core started port=$p (net-merge Balancer, MIT)")
            p
        }.getOrElse {
            LogBus.append("W/NetMerge: stage=go-core failed: ${it.message}, kotlin fallback")
            0
        }
    }

    private fun applyGoStats(json: String) {
        // Minimal field extraction; shape is netmerge.Stats() JSON array.
        for (e in entries) {
            val obj = Regex("\\{[^}]*\"name\":\"" + e.kind + "\"[^}]*\\}").find(json)?.value ?: continue
            fun num(k: String) = Regex("\"" + k + "\":([0-9]+)").find(obj)?.groupValues?.get(1)?.toLongOrNull()
            num("total")?.let { e.picks.set(it) }
            num("bytesOut")?.let { e.bytesUp.set(it) }
            num("bytesIn")?.let { e.bytesDown.set(it) }
        }
        publish()
    }

    /** Push current networks (handle/DNS/subnets) to the Go Balancer. */
    private fun pushGoNetworks() {
        val stdin = goStdin ?: return
        if (goPort == 0) return
        fun arr(list: List<String>) = list.joinToString(",", "[", "]") { "\"" + it + "\"" }
        val nets = eligible().joinToString(",", "[", "]") { e ->
            val handle = e.network?.networkHandle?.toString() ?: "0"
            "{\"name\":\"" + e.kind + "\",\"handle\":\"" + handle + "\"," +
                "\"v4\":" + e.hasV4 + ",\"v6\":" + e.hasV6 + ",\"weight\":0," +
                "\"downKbps\":" + e.downKbps + ",\"subnets\":" + arr(e.subnets) +
                ",\"dns\":" + arr(e.dns) + "}"
        }
        val line = "{\"networks\":" + nets + ",\"auto\":" + (!splitEvenly) + "}"
        pool.execute {
            runCatching {
                synchronized(stdin) { stdin.write(line); stdin.newLine(); stdin.flush() }
            }.onFailure { LogBus.append("W/NetMerge: stage=go-core push failed: ${it.message}") }
        }
    }

    @Synchronized
    fun stop(context: Context) {
        if (!running.getAndSet(false)) return
        logStats(final = true)
        val cm = context.getSystemService(ConnectivityManager::class.java)
        callbacks.values.forEach { cb ->
            runCatching { cm?.unregisterNetworkCallback(cb) }
        }
        callbacks.clear()
        runCatching { server?.close() }
        server = null
        runCatching { goStdin?.close() }
        runCatching { goProcess?.destroy() }
        goProcess = null; goPort = 0; goStdin = null
        openSockets.forEach { runCatching { it.close() } }
        openSockets.clear()
        openDatagrams.forEach { runCatching { it.close() } }
        openDatagrams.clear()
        statsThread?.interrupt()
        statsThread = null
        handlerThread?.quitSafely()
        handlerThread = null
        entries.forEach { it.network = null; it.validated = false }
        protectSocket = null
        protectDatagram = null
        LogBus.append("I/NetMerge: stage=stop requests released")
        NetMergeProbe.refresh(context)
    }

    // ------------------------------------------------------------ networks

    private fun entry(kind: String): NetEntry = entries.first { it.kind == kind }

    private fun updateCaps(
        kind: String,
        caps: NetworkCapabilities,
        cm: ConnectivityManager? = null,
        network: Network? = null,
    ) {
        val e = entry(kind)
        e.downKbps = caps.linkDownstreamBandwidthKbps
        e.validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        if (cm != null && network != null) {
            runCatching {
                val lp = cm.getLinkProperties(network)
                e.dns = lp?.dnsServers.orEmpty().mapNotNull { it.hostAddress }
                e.subnets = lp?.linkAddresses.orEmpty().map {
                    (it.address.hostAddress?.substringBefore('%') ?: "") + "/" + it.prefixLength
                }
                e.hasV4 = lp?.linkAddresses.orEmpty().any { it.address is java.net.Inet4Address }
                e.hasV6 = lp?.linkAddresses.orEmpty().any { it.address is java.net.Inet6Address }
            }
        }
    }

    /**
     * Networks eligible for a pick: every PRESENT network. v18
     * excluded present-but-unvalidated networks whenever another
     * network was validated, which is exactly how the card showed
     * "Wi-Fi 0% / mobile 100%" with both icons up (Android often
     * leaves the non-default network unvalidated). An unvalidated
     * network now stays eligible at the minimum share (see
     * [effectiveKbps] + NetMergeWeights.MIN_SHARE_PERCENT) and TCP
     * failover covers a genuinely dead one; UDP, which has no
     * failover, still prefers validated networks in [pickOrder].
     */
    private fun eligible(): List<NetEntry> = entries.filter { it.present }

    /** Bandwidth used for weighting: an unvalidated network beside
     *  a validated one counts as unknown (floor/minimum share),
     *  not at its theoretical link estimate. */
    private fun effectiveKbps(list: List<NetEntry>): List<Int> {
        if (splitEvenly) return list.map { it.downKbps.coerceAtLeast(1) }
        val anyValidated = list.any { it.validated }
        return list.map { if (anyValidated && !it.validated) 0 else it.downKbps }
    }

    private fun sharesOf(list: List<NetEntry>): List<Int> =
        NetMergeWeights.shares(effectiveKbps(list), splitEvenly)

    private fun logNetworks(why: String) {
        val list = eligible()
        val shares = sharesOf(list)
        val detail = entries.joinToString(" ") { e ->
            val idx = list.indexOf(e)
            "${e.kind}=${if (e.present) "up" else "down"}" +
                (if (e.present) "/${e.downKbps}kbps${if (e.validated) "/validated" else "/unvalidated"}" else "") +
                (if (idx >= 0) "/share${shares[idx]}%" else "")
        }
        LogBus.append("I/NetMerge: stage=networks $why $detail")
    }

    private fun logStats(final: Boolean = false) {
        val measured = NetMergeWeights.measuredShares(
            entries.map { it.bytesUp.get() + it.bytesDown.get() },
        )
        val detail = entries.mapIndexed { i, e ->
            "${e.kind}[picks=${e.picks.get()} up=${e.bytesUp.get()} down=${e.bytesDown.get()} " +
                "measuredShare=${measured[i]}%]"
        }.joinToString(" ")
        LogBus.append("I/NetMerge: stage=stats${if (final) " final" else ""} $detail")
    }

    internal fun publish() {
        if (!running.get()) return
        pushGoNetworks()
        val list = eligible()
        val shares = sharesOf(list)
        val measured = NetMergeWeights.measuredShares(
            entries.map { it.bytesUp.get() + it.bytesDown.get() },
        )
        fun net(kind: String): NetMergeState.Net {
            val e = entry(kind)
            val idx = list.indexOf(e)
            return NetMergeState.Net(
                kind = kind,
                present = e.present,
                validated = e.validated,
                downKbps = e.downKbps,
                sharePercent = if (idx >= 0) shares[idx] else 0,
                picks = e.picks.get(),
                bytesUp = e.bytesUp.get(),
                bytesDown = e.bytesDown.get(),
                measuredSharePercent = measured[entries.indexOf(e)],
            )
        }
        NetMergeState.publish(
            NetMergeState.Snapshot(
                running = true,
                port = port,
                wifi = net("wifi"),
                cellular = net("cellular"),
                ethernet = net("ethernet"),
            ),
        )
    }

    /** Pick order for one connection: weighted first choice, then
     *  the rest as failover so a dead network cannot kill the dial. */
    private fun pickOrder(udp: Boolean = false): List<NetEntry> {
        var list = eligible()
        if (list.isEmpty()) return emptyList()
        if (udp) {
            // UDP ASSOCIATE has no failover: a flow pinned to a
            // dead unvalidated network blackholes, so UDP picks
            // only among validated networks when any exist.
            val validated = list.filter { it.validated }
            if (validated.isNotEmpty()) list = validated
        }
        val first = NetMergeWeights.pick(effectiveKbps(list), splitEvenly, Random.nextDouble())
        return listOf(list[first]) + list.filterIndexed { i, _ -> i != first }
    }

    // -------------------------------------------------------------- SOCKS5

    private fun handleClient(client: Socket) {
        openSockets += client
        try {
            client.tcpNoDelay = true
            val input = DataInputStream(client.getInputStream())
            val output = client.getOutputStream()
            // Greeting: VER, NMETHODS, METHODS...
            val ver = input.readUnsignedByte()
            if (ver != 5) return
            val nMethods = input.readUnsignedByte()
            val methods = ByteArray(nMethods)
            input.readFully(methods)
            // No-auth only: this server is loopback and exists for
            // our own core's dialerProxy/detour outbound.
            output.write(byteArrayOf(5, 0))
            output.flush()
            // Request: VER, CMD, RSV, ATYP, DST, PORT
            if (input.readUnsignedByte() != 5) return
            val cmd = input.readUnsignedByte()
            input.readUnsignedByte() // RSV
            val atyp = input.readUnsignedByte()
            val host = readAddress(input, atyp) ?: run {
                reply(output, 8) // address type not supported
                return
            }
            val dstPort = input.readUnsignedShort()
            when (cmd) {
                1 -> connectTcp(client, input, output, host, dstPort)
                3 -> udpAssociate(client, input, output)
                else -> reply(output, 7) // command not supported
            }
        } catch (e: Exception) {
            if (running.get()) {
                LogBus.append("W/NetMerge: stage=pick socks client failed: ${e.javaClass.simpleName}: ${e.message}")
            }
        } finally {
            openSockets -= client
            runCatching { client.close() }
        }
    }

    private fun readAddress(input: DataInputStream, atyp: Int): String? = when (atyp) {
        1 -> {
            val b = ByteArray(4); input.readFully(b)
            InetAddress.getByAddress(b).hostAddress
        }
        3 -> {
            val len = input.readUnsignedByte()
            val b = ByteArray(len); input.readFully(b)
            String(b, Charsets.UTF_8)
        }
        4 -> {
            val b = ByteArray(16); input.readFully(b)
            InetAddress.getByAddress(b).hostAddress
        }
        else -> null
    }

    private fun reply(output: OutputStream, code: Int, bind: InetSocketAddress? = null) {
        val addr = bind?.address?.address ?: byteArrayOf(127, 0, 0, 1)
        val port = bind?.port ?: 0
        val atyp = if (addr.size == 16) 4 else 1
        output.write(byteArrayOf(5, code.toByte(), 0, atyp.toByte()))
        output.write(addr)
        output.write(byteArrayOf((port ushr 8).toByte(), port.toByte()))
        output.flush()
    }

    private fun connectTcp(
        client: Socket,
        clientIn: InputStream,
        clientOut: OutputStream,
        host: String,
        dstPort: Int,
    ) {
        val order = pickOrder()
        if (order.isEmpty()) {
            LogBus.append("W/NetMerge: stage=pick no network up; refusing CONNECT :$dstPort")
            reply(clientOut, 3) // network unreachable
            return
        }
        val shares = sharesOf(eligible())
        var lastError: Exception? = null
        for ((attempt, e) in order.withIndex()) {
            val network = e.network ?: continue
            val upstream = Socket()
            openSockets += upstream
            try {
                // Pin BEFORE connect: this is the whole trick.
                network.bindSocket(upstream)
                protectSocket?.invoke(upstream)
                // Resolve on the pinned network so DNS for the
                // server host also rides it, not the VPN/default.
                val address = resolveOn(network, host)
                upstream.tcpNoDelay = true
                upstream.connect(InetSocketAddress(address, dstPort), CONNECT_TIMEOUT_MS)
                e.picks.incrementAndGet()
                val share = eligible().indexOf(e).takeIf { it >= 0 }?.let { shares.getOrNull(it) } ?: 0
                LogBus.append(
                    "I/NetMerge: stage=pick net=${e.kind} share=$share% dstPort=$dstPort " +
                        "attempt=$attempt picks=${e.picks.get()}",
                )
                publish()
                reply(clientOut, 0, upstream.localSocketAddress as? InetSocketAddress)
                relay(client, clientIn, clientOut, upstream, e)
                return
            } catch (ex: Exception) {
                lastError = ex
                LogBus.append(
                    "W/NetMerge: stage=pick net=${e.kind} CONNECT :$dstPort failed " +
                        "(${ex.javaClass.simpleName}: ${ex.message}); " +
                        if (attempt < order.lastIndex) "failing over" else "no network left",
                )
                runCatching { upstream.close() }
            } finally {
                openSockets -= upstream
            }
        }
        LogBus.append("E/NetMerge: stage=pick all networks failed for CONNECT :$dstPort: ${lastError?.message}")
        runCatching { reply(clientOut, 5) } // connection refused
    }

    // host@network -> (address, atMs). UDP ASSOCIATE resolves per
    // datagram; without a cache every packet paid a DNS lookup on
    // the pinned network, and a dead network's resolver could hang
    // the relay thread indefinitely (getAllByName has no timeout).
    private val resolveCache = ConcurrentHashMap<String, Pair<InetAddress, Long>>()

    private fun resolveOn(network: Network, host: String): InetAddress {
        // IP literal: no DNS needed.
        runCatching {
            val literal = InetAddress.getByName(host)
            if (literal.hostAddress == host || host.contains(':')) return literal
        }
        val key = "$host@$network"
        val now = System.currentTimeMillis()
        resolveCache[key]?.let { (addr, at) ->
            if (now - at < RESOLVE_CACHE_MS) return addr
        }
        // Resolve on the pinned physical network (its own DNS
        // servers, outside the TUN): this is what breaks the
        // DNS-module loop — the server host never resolves through
        // the tunnel it is about to carry. Bounded wait so a dead
        // network fails over instead of hanging the dial.
        val future = pool.submit<InetAddress> {
            val all = network.getAllByName(host)
            // Prefer IPv4: many cellular/Wi-Fi combos have broken
            // v6 paths to the same host.
            all.firstOrNull { it is java.net.Inet4Address } ?: all.first()
        }
        val address = try {
            future.get(RESOLVE_TIMEOUT_MS, java.util.concurrent.TimeUnit.MILLISECONDS)
        } catch (e: Exception) {
            future.cancel(true)
            throw IOException("resolve $host on pinned network failed: ${e.cause?.message ?: e.message}")
        }
        resolveCache[key] = address to now
        return address
    }

    private fun relay(client: Socket, clientIn: InputStream, clientOut: OutputStream, upstream: Socket, e: NetEntry) {
        val upIn = upstream.getInputStream()
        val upOut = upstream.getOutputStream()
        val done = AtomicBoolean(false)
        fun pump(from: InputStream, to: OutputStream, counter: AtomicLong, closeBoth: () -> Unit) {
            val buf = ByteArray(BUFFER_BYTES)
            try {
                while (true) {
                    val n = from.read(buf)
                    if (n < 0) break
                    if (n == 0) continue
                    to.write(buf, 0, n)
                    to.flush()
                    counter.addAndGet(n.toLong())
                }
            } catch (_: Exception) {
                // Peer closed / network lost: tear the pair down.
            } finally {
                if (done.compareAndSet(false, true)) closeBoth()
            }
        }
        val closeBoth: () -> Unit = {
            runCatching { client.shutdownInput() }
            runCatching { upstream.shutdownInput() }
            runCatching { client.close() }
            runCatching { upstream.close() }
        }
        val t = Thread(
            { pump(upIn, clientOut, e.bytesDown, closeBoth) },
            "zed-netmerge-down",
        ).apply { isDaemon = true; start() }
        pump(clientIn, upOut, e.bytesUp, closeBoth)
        runCatching { t.join(JOIN_TIMEOUT_MS) }
        publish()
    }

    /**
     * UDP ASSOCIATE: one pinned DatagramSocket per association,
     * so a UDP flow (QUIC/WireGuard/Hysteria) rides one network,
     * exactly like a TCP connection. SOCKS UDP header is parsed
     * and rebuilt per datagram; fragmented datagrams (FRAG != 0)
     * are dropped, as most SOCKS servers do.
     */
    private fun udpAssociate(client: Socket, clientIn: InputStream, clientOut: OutputStream) {
        val order = pickOrder(udp = true)
        if (order.isEmpty()) {
            LogBus.append("W/NetMerge: stage=pick no network up; refusing UDP ASSOCIATE")
            reply(clientOut, 3)
            return
        }
        val e = order.first()
        val network = e.network
        if (network == null) {
            reply(clientOut, 3)
            return
        }
        val relaySocket = DatagramSocket()
        openDatagrams += relaySocket
        val udpServer = DatagramSocket(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
        openDatagrams += udpServer
        try {
            network.bindSocket(relaySocket)
            protectDatagram?.invoke(relaySocket)
            e.picks.incrementAndGet()
            val shares = sharesOf(eligible())
            val share = eligible().indexOf(e).takeIf { it >= 0 }?.let { shares.getOrNull(it) } ?: 0
            LogBus.append(
                "I/NetMerge: stage=pick net=${e.kind} share=$share% udp=true picks=${e.picks.get()}",
            )
            publish()
            reply(
                clientOut, 0,
                InetSocketAddress(InetAddress.getByName("127.0.0.1"), udpServer.localPort),
            )
            val alive = AtomicBoolean(true)
            // Control connection closing ends the association.
            pool.execute {
                runCatching {
                    val buf = ByteArray(512)
                    while (clientIn.read(buf) >= 0) { /* discard */ }
                }
                alive.set(false)
                runCatching { udpServer.close() }
                runCatching { relaySocket.close() }
            }
            // Replies: upstream -> wrap -> client UDP endpoint.
            val clientUdp = java.util.concurrent.atomic.AtomicReference<InetSocketAddress?>(null)
            pool.execute {
                val buf = ByteArray(65_535)
                while (alive.get() && running.get()) {
                    val packet = DatagramPacket(buf, buf.size)
                    try {
                        relaySocket.receive(packet)
                    } catch (_: Exception) {
                        break
                    }
                    val target = clientUdp.get() ?: continue
                    val wrapped = wrapUdp(packet.address, packet.port, buf, packet.length)
                    e.bytesDown.addAndGet(packet.length.toLong())
                    runCatching {
                        udpServer.send(DatagramPacket(wrapped, wrapped.size, target))
                    }
                }
            }
            // Requests: client -> unwrap -> pinned upstream.
            val buf = ByteArray(65_535)
            while (alive.get() && running.get()) {
                val packet = DatagramPacket(buf, buf.size)
                try {
                    udpServer.receive(packet)
                } catch (_: Exception) {
                    break
                }
                clientUdp.set(InetSocketAddress(packet.address, packet.port))
                val parsed = parseUdp(buf, packet.length) ?: continue
                val (host, dstPort, payloadOff, payloadLen) = parsed
                try {
                    val address = resolveOn(network, host)
                    relaySocket.send(
                        DatagramPacket(buf, payloadOff, payloadLen, InetSocketAddress(address, dstPort)),
                    )
                    e.bytesUp.addAndGet(payloadLen.toLong())
                } catch (ex: Exception) {
                    LogBus.append(
                        "W/NetMerge: stage=pick net=${e.kind} UDP send :$dstPort failed: ${ex.message}",
                    )
                }
            }
        } catch (ex: Exception) {
            LogBus.append("W/NetMerge: stage=pick UDP ASSOCIATE failed: ${ex.javaClass.simpleName}: ${ex.message}")
            runCatching { reply(clientOut, 1) }
        } finally {
            openDatagrams -= relaySocket
            openDatagrams -= udpServer
            runCatching { relaySocket.close() }
            runCatching { udpServer.close() }
            publish()
        }
    }

    private data class UdpTarget(val host: String, val port: Int, val off: Int, val len: Int)

    private fun parseUdp(buf: ByteArray, length: Int): UdpTarget? {
        if (length < 4) return null
        if (buf[2].toInt() != 0) return null // FRAG unsupported
        var off = 4
        val host = when (buf[3].toInt()) {
            1 -> {
                if (length < off + 4 + 2) return null
                val a = InetAddress.getByAddress(buf.copyOfRange(off, off + 4)).hostAddress
                off += 4; a
            }
            3 -> {
                if (length < off + 1) return null
                val len = buf[off].toInt() and 0xFF
                if (length < off + 1 + len + 2) return null
                val a = String(buf, off + 1, len, Charsets.UTF_8)
                off += 1 + len; a
            }
            4 -> {
                if (length < off + 16 + 2) return null
                val a = InetAddress.getByAddress(buf.copyOfRange(off, off + 16)).hostAddress
                off += 16; a
            }
            else -> return null
        }
        val port = ((buf[off].toInt() and 0xFF) shl 8) or (buf[off + 1].toInt() and 0xFF)
        off += 2
        return UdpTarget(host, port, off, length - off)
    }

    private fun wrapUdp(address: InetAddress, port: Int, payload: ByteArray, length: Int): ByteArray {
        val raw = address.address
        val atyp = if (raw.size == 16) 4 else 1
        val out = ByteArray(4 + raw.size + 2 + length)
        out[0] = 0; out[1] = 0; out[2] = 0; out[3] = atyp.toByte()
        raw.copyInto(out, 4)
        out[4 + raw.size] = (port ushr 8).toByte()
        out[5 + raw.size] = port.toByte()
        payload.copyInto(out, 6 + raw.size, 0, length)
        return out
    }

    private const val CONNECT_TIMEOUT_MS = 6_000
    private const val RESOLVE_TIMEOUT_MS = 5_000L
    private const val RESOLVE_CACHE_MS = 60_000L
    private const val BUFFER_BYTES = 32 * 1024
    private const val JOIN_TIMEOUT_MS = 2_000L
    private const val STATS_INTERVAL_MS = 15_000L
}

/**
 * Passive presence probe for the home card while no merged
 * session runs: registerNetworkCallback only (never
 * requestNetwork, so it cannot keep cellular awake or cost
 * data). Publishes wifi/cellular/ethernet presence + downstream
 * bandwidth + the share they WOULD get, so the user sees both
 * networks before connecting. While NetMergeController runs it
 * owns the snapshot and the probe stays out of the way.
 */
object NetMergeProbe {
    private val started = AtomicBoolean(false)
    private val seen = ConcurrentHashMap<String, NetMergeState.Net>()
    private val probing = AtomicBoolean(false)

    private data class CachedProbe(
        val networkKey: String,
        val atMs: Long,
        val publicIp: String,
        val isp: String?,
    )

    private val cache = ConcurrentHashMap<String, CachedProbe>()

    fun start(context: Context) {
        val app = context.applicationContext
        NetMergeState.requestProbe = { force -> probeAsync(app, force) }
        if (!started.compareAndSet(false, true)) {
            refresh(context)
            return
        }
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return
        val kinds = listOf(
            "wifi" to NetworkCapabilities.TRANSPORT_WIFI,
            "cellular" to NetworkCapabilities.TRANSPORT_CELLULAR,
            "ethernet" to NetworkCapabilities.TRANSPORT_ETHERNET,
        )
        for ((kind, transport) in kinds) {
            val request = NetworkRequest.Builder()
                .addTransportType(transport)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            val callback = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    cm.getNetworkCapabilities(network)?.let { caps(kind, it) }
                        ?: run { seen[kind] = NetMergeState.Net(kind, present = true) }
                    publishIdle()
                }

                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                    caps(kind, caps)
                    publishIdle()
                }

                override fun onLost(network: Network) {
                    seen[kind] = NetMergeState.Net(kind)
                    publishIdle()
                }
            }
            runCatching { cm.registerNetworkCallback(request, callback) }
        }
        refresh(context)
    }

    private fun caps(kind: String, caps: NetworkCapabilities) {
        seen[kind] = NetMergeState.Net(
            kind = kind,
            present = true,
            validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
            downKbps = caps.linkDownstreamBandwidthKbps,
        )
    }

    /** One-shot snapshot from allNetworks (home card first paint). */
    fun refresh(context: Context) {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return
        runCatching {
            for (network in cm.allNetworks) {
                val caps = cm.getNetworkCapabilities(network) ?: continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                val kind = when {
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
                    else -> continue
                }
                caps(kind, caps)
            }
        }
        publishIdle()
    }

    /**
     * Probe every present physical network's public IP + ISP with
     * an HTTPS request on a socket bound to THAT network
     * (Network.bindSocket + VpnService.protect), bypassing the
     * TUN and the chosen config entirely — Wi-Fi shows the Wi-Fi
     * exit, mobile shows the mobile exit, even mid-tunnel.
     * Cached per network for [PROBE_CACHE_MS]; [force] re-probes.
     * Logs I/NetMerge stage=probe per network (IP/ISP only, no
     * credentials or config data ever leaves in this request).
     */
    fun probeAsync(context: Context, force: Boolean = false) {
        if (!probing.compareAndSet(false, true)) return
        Thread({
            try {
                probe(context.applicationContext, force)
            } finally {
                probing.set(false)
            }
        }, "zed-netmerge-probe").apply { isDaemon = true; start() }
    }

    private fun probe(context: Context, force: Boolean) {
        val networks = LinkedHashMap<String, Network>()
        // Balancer-requested networks first: they are the merged
        // set, including a cellular network Android would
        // otherwise park (and hide from allNetworks).
        networks.putAll(NetMergeController.networksByKind())
        val cm = context.getSystemService(ConnectivityManager::class.java)
        if (cm != null) {
            runCatching {
                for (network in cm.allNetworks) {
                    val caps = cm.getNetworkCapabilities(network) ?: continue
                    if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                    val kind = when {
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
                        else -> continue
                    }
                    networks.putIfAbsent(kind, network)
                }
            }
        }
        if (networks.isEmpty()) {
            LogBus.append("W/NetMerge: stage=probe no physical network present")
            return
        }
        val now = System.currentTimeMillis()
        // Probe networks in parallel: sequentially, two networks x
        // three endpoints x 8s timeout could take ~48s, so the
        // IP/ISP lines simply never appeared while the user looked.
        val threads = networks.map { (kind, network) ->
            Thread({ probeOne(kind, network, now, force) }, "zed-netmerge-probe-$kind")
                .apply { isDaemon = true; start() }
        }
        threads.forEach { runCatching { it.join(PROBE_JOIN_MS) } }
    }

    private fun probeOne(kind: String, network: Network, now: Long, force: Boolean) {
        run {
            val key = network.toString()
            val cached = cache[kind]
            if (!force && cached != null && cached.networkKey == key &&
                now - cached.atMs < PROBE_CACHE_MS
            ) {
                LogBus.append(
                    "I/NetMerge: stage=probe net=$kind cached ip=${cached.publicIp} isp=${cached.isp ?: "-"}",
                )
                publishProbe(kind, cached.publicIp, cached.isp, probing = false, failed = false)
                return
            }
            publishProbe(kind, null, null, probing = true, failed = false)
            val began = System.currentTimeMillis()
            var found: Pair<String, String?>? = null
            var lastError: String? = null
            for (endpoint in PROBE_ENDPOINTS) {
                val result = runCatching { httpsGetBound(network, endpoint) }
                val body = result.getOrNull()
                if (body == null) {
                    lastError = result.exceptionOrNull()?.let {
                        "${it.javaClass.simpleName}: ${it.message}"
                    }
                    continue
                }
                val info = runCatching {
                    dev.cluvex.zedsecure.data.net.GeoPayload.parse(body)
                }.getOrNull()
                val ip = info?.ipv4 ?: info?.ipv6
                if (ip != null) {
                    found = ip to info?.isp
                    break
                }
                lastError = "no ip in $endpoint response"
            }
            val took = System.currentTimeMillis() - began
            if (found != null) {
                cache[kind] = CachedProbe(key, System.currentTimeMillis(), found.first, found.second)
                LogBus.append(
                    "I/NetMerge: stage=probe net=$kind ip=${found.first} " +
                        "isp=${found.second ?: "-"} ms=$took",
                )
                publishProbe(kind, found.first, found.second, probing = false, failed = false)
            } else {
                LogBus.append(
                    "W/NetMerge: stage=probe net=$kind failed ms=$took error=$lastError",
                )
                publishProbe(kind, null, null, probing = false, failed = true)
            }
        }
    }

    private fun publishProbe(
        kind: String,
        publicIp: String?,
        isp: String?,
        probing: Boolean,
        failed: Boolean,
    ) {
        val snap = NetMergeState.snapshot.value
        fun update(net: NetMergeState.Net): NetMergeState.Net =
            if (net.kind != kind) net
            else net.copy(
                present = true,
                publicIp = publicIp ?: net.publicIp,
                isp = isp ?: net.isp,
                probing = probing,
                probeFailed = failed,
            )
        NetMergeState.publish(
            snap.copy(
                wifi = update(snap.wifi),
                cellular = update(snap.cellular),
                ethernet = update(snap.ethernet),
            ),
        )
    }

    /**
     * Minimal HTTPS GET on a socket pinned to [network]: DNS via
     * the network, bindSocket before connect, protect() so the
     * TUN can never capture it, TLS with SNI + hostname
     * verification. Returns the response body.
     */
    private fun httpsGetBound(network: Network, url: String): String {
        val uri = java.net.URI(url)
        val host = uri.host ?: throw IOException("bad probe url")
        val path = (uri.rawPath?.takeIf { it.isNotEmpty() } ?: "/") +
            (uri.rawQuery?.let { "?$it" } ?: "")
        val addresses = network.getAllByName(host)
        val address = addresses.firstOrNull { it is java.net.Inet4Address }
            ?: addresses.firstOrNull()
            ?: throw IOException("no address for $host")
        val plain = Socket()
        try {
            network.bindSocket(plain)
            VpnSocketGuard.protect(plain)
            plain.connect(InetSocketAddress(address, 443), PROBE_TIMEOUT_MS)
            plain.soTimeout = PROBE_TIMEOUT_MS
            val factory = javax.net.ssl.SSLSocketFactory.getDefault()
                as javax.net.ssl.SSLSocketFactory
            val tls = factory.createSocket(plain, host, 443, true)
                as javax.net.ssl.SSLSocket
            tls.sslParameters = tls.sslParameters.apply {
                endpointIdentificationAlgorithm = "HTTPS"
                serverNames = listOf(javax.net.ssl.SNIHostName(host))
            }
            tls.soTimeout = PROBE_TIMEOUT_MS
            tls.startHandshake()
            val out = tls.outputStream
            out.write(
                ("GET $path HTTP/1.1\r\nHost: $host\r\n" +
                    "User-Agent: ZedSecure\r\nAccept: application/json\r\n" +
                    "Connection: close\r\n\r\n").toByteArray(Charsets.US_ASCII),
            )
            out.flush()
            val raw = tls.inputStream.readBytes()
            val text = String(raw, Charsets.UTF_8)
            val split = text.indexOf("\r\n\r\n")
            if (split < 0) throw IOException("malformed probe response")
            val headers = text.substring(0, split).lowercase()
            if (!headers.startsWith("http/1.1 200") && !headers.startsWith("http/1.0 200")) {
                throw IOException("probe http status: ${text.lineSequence().firstOrNull()}")
            }
            var body = text.substring(split + 4)
            if ("transfer-encoding: chunked" in headers) body = dechunk(body)
            return body
        } finally {
            runCatching { plain.close() }
        }
    }

    private fun dechunk(body: String): String {
        val out = StringBuilder()
        var rest = body
        while (true) {
            val eol = rest.indexOf("\r\n")
            if (eol < 0) break
            val size = rest.substring(0, eol).trim().substringBefore(';')
                .toIntOrNull(16) ?: break
            if (size <= 0) break
            val start = eol + 2
            out.append(rest.substring(start, minOf(start + size, rest.length)))
            rest = rest.substring(minOf(start + size + 2, rest.length))
        }
        return out.toString()
    }

    private const val PROBE_CACHE_MS = 5 * 60_000L
    private const val PROBE_TIMEOUT_MS = 8_000
    private const val PROBE_JOIN_MS = 30_000L
    private val PROBE_ENDPOINTS = listOf(
        "https://ipwho.is/",
        "https://api.ip.sb/geoip",
        "https://ipapi.co/json/",
        // IP-only last resort: an IP line without ISP beats no line.
        "https://api64.ipify.org?format=json",
    )

    private fun publishIdle() {
        if (NetMergeController.isRunning) return
        val wifi = seen["wifi"] ?: NetMergeState.Net("wifi")
        val cellular = seen["cellular"] ?: NetMergeState.Net("cellular")
        val ethernet = seen["ethernet"] ?: NetMergeState.Net("ethernet")
        val present = listOf(wifi, cellular, ethernet).filter { it.present }
        // Every present network previews a share (v18 excluded
        // present-but-unvalidated ones -> "Wi-Fi 0% / mobile 100%"
        // with both icons up). Unvalidated beside validated counts
        // as unknown bandwidth = minimum share, same as the
        // controller's pick weighting.
        val eligible = present
        val anyValidated = present.any { it.validated }
        val effective = present.map { if (anyValidated && !it.validated) 0 else it.downKbps }
        // Idle share preview uses bandwidth weights; the even-split
        // setting applies at connect time and is shown on the card.
        val shares = NetMergeWeights.shares(effective, splitEvenly = false)
        fun withShare(net: NetMergeState.Net): NetMergeState.Net {
            val idx = eligible.indexOfFirst { it.kind == net.kind }
            return if (idx >= 0) net.copy(sharePercent = shares[idx]) else net.copy(sharePercent = 0)
        }
        NetMergeState.publish(
            NetMergeState.Snapshot(
                running = false,
                wifi = withShare(wifi),
                cellular = withShare(cellular),
                ethernet = withShare(ethernet),
            ),
        )
    }
}

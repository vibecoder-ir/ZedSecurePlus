package dev.cluvex.zedsecure.core

import android.content.Context
import dev.cluvex.zedsecure.core.AppLog as Log
import dev.cluvex.zedsecure.domain.config.AppsScriptProfile
import dev.cluvex.zedsecure.domain.config.AppsScriptTestResult
import dev.cluvex.zedsecure.domain.config.LocalProxyAuth
import dev.cluvex.zedsecure.domain.config.MHR_403_GUIDANCE_FA
import dev.cluvex.zedsecure.domain.config.PersonalCaKind
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.util.Base64
import java.util.Collections
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import java.security.cert.X509Certificate
import java.util.concurrent.atomic.AtomicBoolean
import java.util.zip.GZIPInputStream
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import org.json.JSONArray
import org.json.JSONObject
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import javax.net.SocketFactory
import javax.net.ssl.TrustManagerFactory

/**
 * Google Apps Script relay data plane (Zyrln / MasterHttpRelay),
 * ported from zyrln's relay/appscript/relay.go + relay/tunnel.
 *
 * Wire protocol: POST JSON to the domain-fronted exec URL — TLS to
 * the front domain (default www.google.com, SNI + hostname check on
 * the front), HTTP Host script.google.com, path
 * /macros/s/<id>/exec (exact upstream mhrv-rs path, no query). Apps Script answers
 * 302 to a one-shot googleusercontent URL, which is GET-fetched the
 * same fronted way; redirects are followed for up to 5 hops.
 * MasterHttpRelay fetch is plain JSON both ways — no gz request
 * flag and no {"z": base64-gzip} envelope (that envelope is kept
 * for Zyrln only, whose script honours gz:1).
 *
 * Two modes, chosen per profile (auto = tunnel, then fetch):
 *  - tunnel (Zyrln with a VPS/Cloudflare exit): raw TCP via
 *    {"k","t":{op:open|tx|rx|close,id,target,data(base64),wait_ms}}.
 *    Any TCP destination works; HTTPS stays end-to-end encrypted.
 *    Polling rx makes it high-latency by design (~1-2s round trips).
 *  - fetch (MasterHttpRelay / no exit): one HTTP request per call,
 *    {"k","m","u","h","b"(base64),"r":false} ->
 *    {"s","h","b"(base64)}. HTTPS is terminated locally with a leaf
 *    from the personal MHR CA (mhr-ca.crt/mhr-ca.key, separate from
 *    the MITM-DomainFronting mycert.* pair), so that CA must be installed
 *    as an Android user CA and only browsers/apps trusting user CAs
 *    work. Non-HTTP TCP and UDP cannot ride fetch mode.
 *
 * Local front: SOCKS5 on [socksPort] (what the routing front and
 * cross-chain carriers dial) plus an HTTP proxy on [httpPort]
 * (CONNECT + absolute-URI), like the upstream desktop proxy.
 * TCP only; SOCKS UDP ASSOCIATE is refused, never leaked.
 *
 * [protectSocket] must VpnService.protect() every front socket
 * before connect, or the relay loops into the TUN.
 */
class AppsScriptController(
    private val context: Context,
    private val protectSocket: (Socket) -> Boolean,
    private val onStopped: (String?) -> Unit = {},
) {
    private val active = AtomicBoolean(false)
    private val generation = AtomicInteger(0)
    private val clients: MutableSet<Socket> = Collections.synchronizedSet(mutableSetOf())
    private val pool = Executors.newCachedThreadPool { r ->
        Thread(r, "apps-script").apply { isDaemon = true }
    }

    @Volatile private var profile: AppsScriptProfile? = null
    @Volatile private var socksListener: ServerSocket? = null
    @Volatile private var httpListener: ServerSocket? = null
    @Volatile private var socksPort: Int = 0

    /** Set after the first tunnel-open failure in auto mode. */
    @Volatile private var tunnelUnavailable: String? = null
    private val sniCursor = AtomicInteger(0)
    /** Upstream mhrv-rs: h2 first, sticky-disable on a 421
     *  :authority/SNI fronting refusal, then h1. Reset per start. */
    @Volatile private var h2Disabled = false

    private fun logRank(level: String) = when (level) {
        "debug" -> 0; "info" -> 1; "warn" -> 2; else -> 3
    }
    private fun mhr(level: String, msg: String) {
        val min = logRank(profile?.logLevel ?: "info")
        if (logRank(level) < min) return
        when (level) {
            "debug" -> Log.d("MHR", msg); "warn" -> Log.w("MHR", msg)
            "error" -> Log.e("MHR", msg); else -> Log.i("MHR", msg)
        }
    }
    /**
     * SNI candidates for one fronted request: the profile front
     * domain (www.google.com) FIRST, then the rotation pool.
     * v20 started at the pool head (ww.google.com), whose edge
     * answered the Host/SNI split with a 403 login HTML page and
     * the script was never hit. Pool order after the front still
     * rotates per request so parallel copies spread their retries.
     */
    private fun sniCandidates(clean: AppsScriptProfile): List<String> {
        if (clean.kind != AppsScriptProfile.KIND_MASTER_HTTP_RELAY) {
            return listOf(clean.frontDomain)
        }
        val pool = clean.sniRotation.filter { it != clean.frontDomain }
        if (pool.isEmpty()) return listOf(clean.frontDomain)
        val offset = Math.floorMod(sniCursor.getAndIncrement(), pool.size)
        return listOf(clean.frontDomain) + pool.drop(offset) + pool.take(offset)
    }

    val isRunning: Boolean get() = active.get()

    fun start(profile: AppsScriptProfile, socksPort: Int, httpPort: Int): Boolean {
        stop()
        val clean = profile.normalized()
        this.profile = clean
        mhr("info", "stage=start kind=${clean.kind} mode=${clean.mode} mhrMode=${clean.mhrMode} front=${clean.frontDomain} google_ip=${clean.googleIp} sniPool=${clean.sniRotation.size} verifyTls=${clean.verifyUpstreamTls} youtubeRelay=${clean.youtubeThroughRelay} log_level=${clean.logLevel} parallel_relay=${clean.parallelRelay} blockQuic=${clean.blockQuic} blockStun=${clean.blockStunTurn} blockDoh=${clean.blockDoh} bypassDoh=${clean.bypassDoh} coalesce=${clean.coalesceStepMs}/${clean.coalesceMaxMs}ms upstreamSocks5=${clean.upstreamSocks5.ifBlank { "direct" }} split=${clean.appSplitMode}:${clean.appSplitPackages.size} socks=127.0.0.1:$socksPort http=127.0.0.1:$httpPort valid=${clean.isValid}")
        if (!clean.isValid) {
            Log.e("MHR", "stage=config FAILED: no usable deployment id / auth key — check deployment URL/ID and AUTH_KEY")
            onStopped("Apps Script profile has no usable deployment id / auth key")
            return false
        }
        this.profile = clean
        this.socksPort = socksPort
        tunnelUnavailable = null
        h2Disabled = false
        val socks = bind(socksPort) ?: return false
        val http = bind(httpPort)
        if (http == null) {
            runCatching { socks.close() }
            return false
        }
        socksListener = socks
        httpListener = http
        active.set(true)
        Log.i(
            TAG,
            "${clean.label} SOCKS5 127.0.0.1:$socksPort + HTTP 127.0.0.1:$httpPort " +
                "-> ${clean.frontDomain} (script.google.com), mode=${clean.mode}; TCP only",
        )
        pool.execute { acceptLoop(socks) { handleSocks(it) } }
        pool.execute { acceptLoop(http) { handleHttpProxy(it) } }
        // Warm the script instance + surface a wrong key in the log
        // early; readiness itself is proven by awaitReady's real fetch.
        if (clean.kind == AppsScriptProfile.KIND_MASTER_HTTP_RELAY &&
            clean.mhrMode == AppsScriptProfile.MHR_MODE_DIRECT
        ) {
            mhr("info", "stage=ping skipped mode=direct (no relay)")
        } else pool.execute {
            runCatching { pingOnce(clean, timeoutMs = 30_000) }
                .onSuccess { mhr("info", "stage=ping ok $it") }
                .onFailure { mhr("error", "stage=ping FAILED: ${it.message}") }
        }
        return true
    }

    /**
     * Real traffic proof (SOCKS CONNECT + HEAD), like Firefox.
     * requireHttpOk: this relay answers CONNECT before the fetch
     * runs and turns a failed fetch into a local 502, so "some
     * bytes came back" (the shared default) proved nothing here.
     */
    fun awaitReady(timeoutMs: Int = 60_000): Boolean =
        active.get() && TunnelReadiness.verify(socksPort, timeoutMs, requireHttpOk = true)

    /**
     * One real relay round trip, no listeners needed (start()'s
     * warm-up and the in-app deployment test share this).
     * MasterHttpRelay has no ping op: ping is a real small fetch
     * {k,m:GET,u:https://example.com/,h:{},r:false} and success is
     * judged on the fetch reply's `s`/`e` — never on an `ok`/`t`
     * field the MHR script does not send. Zyrln keeps its tunnel
     * ping op and its ok=true check. Returns a log/status summary.
     */
    private fun pingOnce(clean: AppsScriptProfile, timeoutMs: Int): String {
        if (clean.kind == AppsScriptProfile.KIND_MASTER_HTTP_RELAY) {
            val payload = JSONObject()
                .put("k", clean.authKey)
                .put("m", "GET")
                .put("u", "https://example.com/")
                .put("r", true)
            val (reply, httpStatus) = roundTripWithStatus(payload.toString(), timeoutMs)
            val obj = parseRelayJson(reply)
            obj.optString("e").takeIf { it.isNotEmpty() }
                ?.let { throw IOException("relay error: $it (http=$httpStatus)") }
            val status = obj.optInt("s", 0)
            if (status !in 200..399) {
                throw IOException(
                    "ping fetch failed s=$status http=$httpStatus: ${reply.take(200)}",
                )
            }
            return "http=$httpStatus s=$status replyBytes=${reply.length}"
        }
        val reply = roundTrip(
            JSONObject().put("k", clean.authKey)
                .put("t", JSONObject().put("op", "ping")).toString(),
            timeoutMs = timeoutMs,
        )
        // Parse it: v20 logged "ping ok" for a 403 HTML login page
        // because any body counted as success.
        val obj = parseRelayJson(reply)
        obj.optString("e").takeIf { it.isNotEmpty() }
            ?.let { throw IOException("relay error: $it") }
        if (!obj.optBoolean("ok")) {
            throw IOException("ping reply without ok=true: ${reply.take(200)}")
        }
        return "replyBytes=${reply.length}"
    }

    /**
     * In-app deployment test (sheet button): runs [pingOnce]
     * against [profile] on this throwaway controller and reports
     * the EXACT HTTP status (and relay `s` when JSON came back),
     * plus the Persian Anyone / Execute-as-Me / Deployment-ID
     * guidance on a 403. Blocking; call off the main thread.
     */
    fun testOnce(profile: AppsScriptProfile, timeoutMs: Int = 30_000): AppsScriptTestResult {
        val clean = profile.normalized()
        this.profile = clean
        if (!clean.isValid) {
            return AppsScriptTestResult(
                ok = false,
                message = "Deployment ID/URL یا AUTH_KEY کامل نیست. $MHR_403_GUIDANCE_FA",
            )
        }
        if (clean.kind == AppsScriptProfile.KIND_MASTER_HTTP_RELAY &&
            clean.mhrMode == AppsScriptProfile.MHR_MODE_DIRECT
        ) {
            return AppsScriptTestResult(ok = true, message = "حالت Direct است؛ رله‌ای برای تست نیست.")
        }
        return try {
            val summary = pingOnce(clean, timeoutMs)
            val http = Regex("http=(\\d+)").find(summary)?.groupValues?.get(1)?.toIntOrNull()
            val relay = Regex("s=(\\d+)").find(summary)?.groupValues?.get(1)?.toIntOrNull()
            AppsScriptTestResult(
                ok = true, httpStatus = http, relayStatus = relay,
                message = "رله جواب داد: $summary",
            )
        } catch (e: RelayHttpException) {
            AppsScriptTestResult(
                ok = false, httpStatus = e.status,
                message = buildString {
                    append("HTTP ${e.status}: ${e.message}")
                    if (e.status == 403) append("\n").append(MHR_403_GUIDANCE_FA)
                },
            )
        } catch (e: Exception) {
            val http = Regex("http=(\\d+)").find(e.message.orEmpty())
                ?.groupValues?.get(1)?.toIntOrNull()
            val relay = Regex("\\bs=(\\d+)").find(e.message.orEmpty())
                ?.groupValues?.get(1)?.toIntOrNull()
            AppsScriptTestResult(
                ok = false, httpStatus = http, relayStatus = relay,
                message = buildString {
                    append(e.message ?: e.javaClass.simpleName)
                    if (http == 403 || relay == 403) append("\n").append(MHR_403_GUIDANCE_FA)
                },
            )
        }
    }

    @Synchronized
    fun stop() {
        generation.incrementAndGet()
        if (!active.getAndSet(false) && socksListener == null) return
        runCatching { socksListener?.close() }
        runCatching { httpListener?.close() }
        socksListener = null
        httpListener = null
        synchronized(clients) {
            clients.forEach { runCatching { it.close() } }
            clients.clear()
        }
        Log.i("MHR", "stage=stop stopped")
    }

    fun shutdown() {
        stop()
        pool.shutdownNow()
    }

    private fun bind(port: Int): ServerSocket? = try {
        ServerSocket().apply {
            reuseAddress = true
            bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), port), 128)
        }
    } catch (e: Exception) {
        Log.e(TAG, "bind 127.0.0.1:$port failed", e)
        onStopped(e.message ?: "Apps Script proxy bind failed")
        null
    }

    private fun acceptLoop(listener: ServerSocket, handler: (Socket) -> Unit) {
        while (active.get()) {
            val client = try {
                listener.accept()
            } catch (e: Exception) {
                if (active.get()) Log.w(TAG, "accept failed: ${e.message}")
                return
            }
            // Bounded concurrency: several paired apps share this
            // lane; unbounded clients/threads let one app's
            // connection flood starve every other app until the
            // lane stops responding. Excess connections are
            // refused fast, existing ones keep flowing.
            val admitted = synchronized(clients) {
                if (clients.size >= MAX_CLIENTS) false
                else { clients += client; true }
            }
            if (!admitted) {
                Log.w(TAG, "client cap $MAX_CLIENTS reached; refusing new connection")
                runCatching { client.close() }
                continue
            }
            pool.execute {
                try {
                    handler(client)
                } catch (e: Exception) {
                    Log.d(TAG, "client ended: ${e.message}")
                } finally {
                    clients -= client
                    runCatching { client.close() }
                }
            }
        }
    }

    // -- SOCKS5 front ---------------------------------------------------

    private fun handleSocks(client: Socket) {
        client.tcpNoDelay = true
        client.soTimeout = HANDSHAKE_TIMEOUT_MS
        val input = client.getInputStream()
        val output = client.getOutputStream()
        if (!socksHandshake(input, output)) return
        val header = readExactly(input, 4) ?: return
        if (header[0].toInt() != 0x05) return
        val command = header[1].toInt() and 0xff
        val host = when (header[3].toInt() and 0xff) {
            0x01 -> readExactly(input, 4)?.joinToString(".") { (it.toInt() and 0xff).toString() }
            0x03 -> {
                val length = input.read()
                if (length <= 0) null else readExactly(input, length)?.decodeToString()
            }
            0x04 -> readExactly(input, 16)?.let { InetAddress.getByAddress(it).hostAddress }
            else -> null
        }
        val portBytes = readExactly(input, 2)
        if (host.isNullOrBlank() || portBytes == null) {
            socksReply(output, 0x08)
            return
        }
        val port = ((portBytes[0].toInt() and 0xff) shl 8) or (portBytes[1].toInt() and 0xff)
        if (command != 0x01) {
            val why = when {
                port == 443 && profile?.blockQuic == true -> "stage=block-quic"
                port in STUN_PORTS && profile?.blockStunTurn == true -> "stage=block-stun-turn"
                else -> "stage=udp-refused"
            }
            mhr("warn", "$why refusing SOCKS command $command to $host:$port (TCP only)")
            Log.w(TAG, "refusing SOCKS command $command to $host:$port — Apps Script relay carries TCP only, UDP unsupported")
            socksReply(output, 0x07)
            return
        }
        client.soTimeout = 0
        serveConnect(client, input, host, port) { ok -> socksReply(output, if (ok) 0x00 else 0x05) }
    }

    private fun socksHandshake(input: InputStream, output: OutputStream): Boolean {
        val greeting = readExactly(input, 2) ?: return false
        if (greeting[0].toInt() != 0x05) return false
        val methods = readExactly(input, greeting[1].toInt() and 0xff) ?: return false
        val offered = methods.map { it.toInt() and 0xff }.toSet()
        val credentials = LocalProxyAuth.current
        return when {
            0x00 in offered -> {
                output.write(byteArrayOf(0x05, 0x00)); output.flush(); true
            }
            credentials != null && 0x02 in offered -> {
                output.write(byteArrayOf(0x05, 0x02)); output.flush()
                val head = readExactly(input, 2) ?: return false
                val user = readExactly(input, head[1].toInt() and 0xff)?.decodeToString() ?: return false
                val passLength = input.read()
                if (passLength < 0) return false
                val pass = readExactly(input, passLength)?.decodeToString() ?: return false
                val ok = user == credentials.user && pass == credentials.pass
                output.write(byteArrayOf(0x01, if (ok) 0x00 else 0x01)); output.flush()
                ok
            }
            else -> {
                output.write(byteArrayOf(0x05, 0xff.toByte())); output.flush(); false
            }
        }
    }

    private fun socksReply(output: OutputStream, code: Int) {
        runCatching {
            output.write(byteArrayOf(0x05, code.toByte(), 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            output.flush()
        }
    }

    // -- HTTP proxy front -------------------------------------------------

    private fun handleHttpProxy(client: Socket) {
        client.tcpNoDelay = true
        client.soTimeout = HANDSHAKE_TIMEOUT_MS
        val input = client.getInputStream()
        val output = client.getOutputStream()
        val head = readHttpHead(input) ?: return
        val parts = head.firstLine.split(' ')
        if (parts.size < 2) return
        val method = parts[0].uppercase()
        val target = parts[1]
        client.soTimeout = 0
        if (method == "CONNECT") {
            val authority = target.removePrefix("[").let { raw ->
                if (target.startsWith("[")) {
                    val end = target.indexOf(']')
                    target.substring(1, end) to target.substring(end + 2).toIntOrNull()
                } else {
                    raw.substringBeforeLast(':') to raw.substringAfterLast(':').toIntOrNull()
                }
            }
            val port = authority.second ?: 443
            serveConnect(client, input, authority.first, port) { ok ->
                runCatching {
                    output.write(
                        if (ok) {
                            "HTTP/1.1 200 Connection Established\r\n\r\n".encodeToByteArray()
                        } else {
                            "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n".encodeToByteArray()
                        },
                    )
                    output.flush()
                }
            }
            return
        }
        // Absolute-URI plain HTTP request: relay it as one fetch.
        val url = if (target.startsWith("http://", true) || target.startsWith("https://", true)) {
            target
        } else {
            val host = head.header("host") ?: return
            "http://$host$target"
        }
        relayHttp(client, input, output, scheme = url.substringBefore("://"), authority = URI(url).authority ?: "", firstHead = head, firstUrl = url)
    }

    // -- CONNECT dispatch: tunnel first (auto), fetch fallback -----------

    private fun serveConnect(
        client: Socket,
        input: InputStream,
        host: String,
        port: Int,
        reply: (Boolean) -> Unit,
    ) {
        val clean = profile ?: run { reply(false); return }
        mhr("info", "stage=connect target=$host:$port mode=${clean.mode} mhrMode=${clean.mhrMode}")
        if (port in STUN_PORTS && clean.blockStunTurn) {
            mhr("warn", "stage=block-stun-turn refusing $host:$port")
            reply(false); return
        }
        if (port == 853 && clean.bypassDoh) {
            mhr("info", "stage=bypass-doh direct $host:853")
            directRelay(client, input, host, port, reply); return
        }
        if (isDohHost(host) && clean.bypassDoh && !clean.blockDoh) {
            mhr("info", "stage=bypass-doh direct $host:$port")
            directRelay(client, input, host, port, reply); return
        }
        if (isDohHost(host) && clean.blockDoh) {
            mhr("warn", "stage=block-doh refusing $host:$port (forces system DNS)")
            reply(false); return
        }
        if (clean.kind == AppsScriptProfile.KIND_MASTER_HTTP_RELAY &&
            clean.mhrMode == AppsScriptProfile.MHR_MODE_DIRECT
        ) {
            mhr("info", "stage=direct target=$host:$port (no relay)")
            directRelay(client, input, host, port, reply); return
        }
        if (!clean.youtubeThroughRelay && isYoutubeHost(host) && (port == 80 || port == 443)) {
            mhr("info", "stage=youtube-direct target=$host:$port (SNI-rewrite/direct, not relay)")
            directRelay(client, input, host, port, reply); return
        }
        if (port == 853) {
            // Private DNS (DoT) cannot ride the fetch relay and must
            // never be sent as DoT/853: refuse fast so Android
            // falls back to plain DNS through the TUN dns-module.
            mhr("warn", "stage=${if (clean.blockDoh) "block-doh" else "dns"} refusing DoT $host:853 (fetch relay is HTTP-only; use plain DNS, not DoT/853)")
            reply(false); return
        }
        val wantTunnel = if (clean.kind == AppsScriptProfile.KIND_MASTER_HTTP_RELAY) {
            clean.mhrMode == AppsScriptProfile.MHR_MODE_FULL_TUNNEL
        } else {
            clean.mode == AppsScriptProfile.MODE_TUNNEL ||
                (clean.mode == AppsScriptProfile.MODE_AUTO && tunnelUnavailable == null)
        }
        if (wantTunnel) {
            val session = runCatching { tunnelOpen(host, port) }
            session.onSuccess { id ->
                reply(true)
                tunnelRelay(client, input, id)
                return
            }
            val reason = session.exceptionOrNull()?.message ?: "tunnel open failed"
            if (clean.mode == AppsScriptProfile.MODE_TUNNEL ||
                clean.mhrMode == AppsScriptProfile.MHR_MODE_FULL_TUNNEL
            ) {
                mhr("error", "stage=tunnel-open FAILED target=$host:$port reason=$reason")
                reply(false)
                return
            }
            tunnelUnavailable = reason
            Log.w("MHR", "stage=tunnel-open unavailable reason=$reason; falling back to fetch/MITM")
            Log.i("MITM", "stage=fetch-fallback target=$host:$port")
        }
        // Fetch mode only speaks HTTP(S).
        if (port != 80 && port != 443) {
            Log.w("MHR", "stage=connect refused target=$host:$port reason=fetch-http-only")
            reply(false)
            return
        }
        reply(true)
        if (port == 443) {
            val sslContext = MitmCa.serverContext(context, host, PersonalCaKind.MHR)
            if (sslContext == null) {
                Log.e("MITM", "stage=ca FAILED target=$host reason=no-personal-ca hint=generate the MHR CA in the MasterHttpRelay sheet, save mhr-ca.crt to Downloads, install as Android CA certificate")
                return
            }
            val tls = sslContext.socketFactory.createSocket(client, host, port, true) as SSLSocket
            tls.useClientMode = false
            tls.soTimeout = HANDSHAKE_TIMEOUT_MS
            runCatching { tls.startHandshake() }
                .onFailure {
                    Log.e("MITM", "stage=tls-handshake FAILED target=$host reason=${it.message} hint=CA not trusted by this app/browser — install mhr-ca.crt (the MHR CA, not mycert.crt) as Android CA certificate (Settings > Security > Install from device storage > CA certificate); apps with pinning will still fail")
                    return
                }
            tls.soTimeout = 0
            relayHttp(
                tls,
                BufferedInputStream(tls.inputStream),
                tls.outputStream,
                scheme = "https",
                authority = if (port == 443) host else "$host:$port",
            )
        } else {
            relayHttp(client, input, client.getOutputStream(), scheme = "http", authority = host)
        }
    }

    private fun isYoutubeHost(host: String): Boolean {
        val h = host.lowercase()
        return h == "youtube.com" || h.endsWith(".youtube.com") || h == "youtu.be" ||
            h.endsWith(".youtu.be") || h == "ytimg.com" || h.endsWith(".ytimg.com") ||
            h.endsWith(".googlevideo.com")
    }
    private fun isDohHost(host: String): Boolean = host.lowercase() in DOH_HOSTS

    /** Direct TCP (Direct mode / YouTube / Bypass DoH), via upstream SOCKS5 if set. */
    private fun directRelay(client: Socket, input: InputStream, host: String, port: Int, reply: (Boolean) -> Unit) {
        val upstream = runCatching { dialUpstream(host, port) }.getOrElse {
            mhr("error", "stage=direct FAILED target=$host:$port reason=${it.message}")
            reply(false); return
        }
        reply(true)
        val closed = AtomicBoolean(false)
        pool.execute {
            runCatching {
                val buf = ByteArray(32 * 1024)
                while (active.get() && !closed.get()) {
                    val n = input.read(buf); if (n < 0) break
                    upstream.outputStream.write(buf, 0, n); upstream.outputStream.flush()
                }
            }
            closed.set(true); runCatching { upstream.shutdownOutput() }
        }
        runCatching {
            val buf = ByteArray(32 * 1024)
            val upIn = upstream.inputStream; val out = client.getOutputStream()
            while (active.get() && !closed.get()) {
                val n = upIn.read(buf); if (n < 0) break
                out.write(buf, 0, n); out.flush()
            }
        }
        closed.set(true); runCatching { upstream.close() }
    }

    /** Dial host:port direct (protected) or through upstream_socks5. */
    private fun dialUpstream(host: String, port: Int): Socket {
        val clean = profile
        val upstream = clean?.upstreamSocks5.orEmpty()
        if (upstream.isBlank()) {
            val socket = Socket(); socket.tcpNoDelay = true
            if (!protectSocket(socket)) throw IOException("VpnService.protect failed")
            socket.connect(InetSocketAddress(host, port), CONNECT_TIMEOUT_MS)
            return socket
        }
        val upHost = upstream.substringBeforeLast(':')
        val upPort = upstream.substringAfterLast(':').toInt()
        mhr("debug", "stage=upstream-socks5 via=$upstream target=$host:$port")
        val socket = Socket(); socket.tcpNoDelay = true
        if (!protectSocket(socket)) throw IOException("VpnService.protect failed")
        socket.connect(InetSocketAddress(upHost, upPort), CONNECT_TIMEOUT_MS)
        socket.soTimeout = HANDSHAKE_TIMEOUT_MS
        val out = socket.outputStream; val inp = socket.inputStream
        out.write(byteArrayOf(0x05, 0x01, 0x00)); out.flush()
        val greet = readExactly(inp, 2) ?: throw IOException("upstream SOCKS5 no greeting")
        if (greet[1].toInt() != 0x00) throw IOException("upstream SOCKS5 auth refused")
        val hostBytes = host.encodeToByteArray()
        val req = ByteArrayOutputStream()
        req.write(byteArrayOf(0x05, 0x01, 0x00, 0x03, hostBytes.size.toByte()))
        req.write(hostBytes); req.write(port shr 8); req.write(port and 0xff)
        out.write(req.toByteArray()); out.flush()
        val head = readExactly(inp, 4) ?: throw IOException("upstream SOCKS5 no reply")
        if (head[1].toInt() != 0x00) throw IOException("upstream SOCKS5 connect refused code=${head[1].toInt() and 0xff}")
        val addrLen = when (head[3].toInt() and 0xff) {
            0x01 -> 4; 0x04 -> 16
            0x03 -> inp.read().also { if (it < 0) throw IOException("upstream SOCKS5 truncated") }
            else -> throw IOException("upstream SOCKS5 bad address type")
        }
        readExactly(inp, addrLen + 2) ?: throw IOException("upstream SOCKS5 truncated reply")
        socket.soTimeout = 0
        return socket
    }

    // -- Fetch relay (MITM HTTP) ------------------------------------------

    private fun relayHttp(
        socket: Socket,
        input: InputStream,
        output: OutputStream,
        scheme: String,
        authority: String,
        firstHead: HttpHead? = null,
        firstUrl: String? = null,
    ) {
        var head = firstHead
        var url = firstUrl
        while (active.get()) {
            // Idle keep-alive connections must not pin a thread /
            // client slot forever (multi-app lane): a connection
            // silent for CLIENT_IDLE_TIMEOUT_MS is closed, the
            // app reconnects. Fetch itself runs on the relay
            // socket with its own deadline, unaffected.
            runCatching { socket.soTimeout = CLIENT_IDLE_TIMEOUT_MS }
            val current = head ?: readHttpHead(input) ?: return
            head = null
            val parts = current.firstLine.split(' ')
            if (parts.size < 2) return
            val method = parts[0].uppercase()
            val path = parts[1]
            val target = url ?: if (path.startsWith("http://", true) || path.startsWith("https://", true)) {
                path
            } else {
                "$scheme://$authority$path"
            }
            url = null
            if (current.header("upgrade") != null) {
                Log.w(TAG, "refusing Upgrade request to $target — fetch relay cannot carry WebSocket")
                writeSimpleResponse(output, 501, "Upgrade not supported by Apps Script fetch relay")
                return
            }
            val body = readHttpBody(input, current) ?: return
            val headers = LinkedHashMap<String, String>()
            for ((name, value) in current.headers) {
                if (name.lowercase() in REQUEST_SKIP_HEADERS) continue
                headers[name] = value
            }
            val response = runCatching { fetch(method, target, headers, body) }
                .getOrElse {
                    Log.e("MHR", "stage=fetch FAILED method=$method target=$target reason=${it.message}")
                    writeSimpleResponse(output, 502, "Apps Script relay failed: ${it.message}")
                    return
                }
            val closeAfter = current.header("connection")?.contains("close", true) == true ||
                response.headers.any { it.first.equals("connection", true) && it.second.contains("close", true) }
            writeFetchResponse(output, method, response, closeAfter)
            if (closeAfter) return
        }
    }

    private class FetchResponse(val status: Int, val headers: List<Pair<String, String>>, val body: ByteArray)

    private fun fetch(
        method: String,
        url: String,
        headers: Map<String, String>,
        body: ByteArray,
    ): FetchResponse {
        val clean = profile ?: throw IOException("relay stopped")
        val payload = JSONObject()
            .put("k", clean.authKey)
            .put("m", method)
            .put("u", url)
            .put("r", true)
        if (headers.isNotEmpty()) payload.put("h", JSONObject(headers))
        // MasterHttpRelay is plain JSON upstream: no gz flag (and
        // no {"z":...} envelope is decoded for it below). Zyrln's
        // script honours gz:1, so it keeps asking.
        if (clean.kind != AppsScriptProfile.KIND_MASTER_HTTP_RELAY) {
            payload.put("gz", 1)
        }
        if (body.isNotEmpty()) {
            payload.put("b", Base64.getEncoder().encodeToString(body))
            headers.entries.firstOrNull { it.key.equals("content-type", true) }
                ?.let { payload.put("ct", it.value) }
        }
        if (clean.kind == AppsScriptProfile.KIND_MASTER_HTTP_RELAY) {
            val pad = ByteArray((0..256).random()).also { java.security.SecureRandom().nextBytes(it) }
            if (pad.isNotEmpty()) payload.put("_pad", Base64.getEncoder().encodeToString(pad))
        }
        val raw = parallelRoundTrip(payload.toString(), FETCH_TIMEOUT_MS)
        val obj = parseRelayJson(raw)
        obj.optString("e").takeIf { it.isNotEmpty() }?.let { throw IOException("relay error: $it") }
        val status = obj.optInt("s", 502)
        val responseHeaders = mutableListOf<Pair<String, String>>()
        obj.optJSONObject("h")?.let { map ->
            for (name in map.keys()) {
                when (val value = map.opt(name)) {
                    is JSONArray -> for (i in 0 until value.length()) {
                        responseHeaders += name to value.optString(i)
                    }
                    else -> if (value != null) responseHeaders += name to value.toString()
                }
            }
        }
        val decoded = obj.optString("b").takeIf { it.isNotEmpty() }
            ?.let { Base64.getDecoder().decode(it) } ?: ByteArray(0)
        return FetchResponse(status, responseHeaders, decoded)
    }

    /** parallel_relay fan-out: N copies race, first success wins. */
    private fun parallelRoundTrip(payload: String, timeoutMs: Int): String {
        val n = (profile?.parallelRelay ?: 1).coerceIn(1, 4)
        if (n == 1) return roundTrip(payload, timeoutMs)
        mhr("debug", "stage=parallel-relay fanout=$n")
        val latch = CountDownLatch(1)
        val result = AtomicReference<String?>()
        val failure = AtomicReference<Exception?>()
        repeat(n) {
            pool.execute {
                runCatching { roundTrip(payload, timeoutMs) }
                    .onSuccess { if (result.compareAndSet(null, it)) latch.countDown() }
                    .onFailure { failure.compareAndSet(null, it as? Exception ?: IOException(it.message)) }
            }
        }
        if (!latch.await(timeoutMs.toLong() + 5_000, TimeUnit.MILLISECONDS)) {
            throw failure.get() ?: IOException("parallel relay timed out fanout=$n")
        }
        return result.get() ?: throw (failure.get() ?: IOException("parallel relay failed"))
    }

    private fun writeFetchResponse(output: OutputStream, method: String, response: FetchResponse, close: Boolean) {
        val head = StringBuilder()
        head.append("HTTP/1.1 ${response.status} ${reasonPhrase(response.status)}\r\n")
        for ((name, value) in response.headers) {
            if (name.lowercase() in RESPONSE_SKIP_HEADERS) continue
            head.append("$name: $value\r\n")
        }
        val body = if (method == "HEAD") ByteArray(0) else response.body
        head.append("Content-Length: ${body.size}\r\n")
        head.append(if (close) "Connection: close\r\n" else "Connection: keep-alive\r\n")
        head.append("\r\n")
        output.write(head.toString().encodeToByteArray())
        if (body.isNotEmpty()) output.write(body)
        output.flush()
    }

    private fun writeSimpleResponse(output: OutputStream, status: Int, message: String) {
        runCatching {
            val body = message.encodeToByteArray()
            output.write(
                ("HTTP/1.1 $status ${reasonPhrase(status)}\r\nContent-Type: text/plain\r\n" +
                    "Content-Length: ${body.size}\r\nConnection: close\r\n\r\n").encodeToByteArray(),
            )
            output.write(body)
            output.flush()
        }
    }

    // -- Tunnel relay (Zyrln exit) -----------------------------------------

    private fun tunnelOpen(host: String, port: Int): String {
        val clean = profile ?: throw IOException("relay stopped")
        val id = UUID.randomUUID().toString()
        val target = if (':' in host && !host.startsWith("[")) "[$host]:$port" else "$host:$port"
        val reply = tunnelOp(
            JSONObject().put("op", "open").put("id", id).put("target", target),
            timeoutMs = TUNNEL_OPEN_TIMEOUT_MS,
        )
        if (!reply.optBoolean("ok")) {
            throw IOException(reply.optString("e").ifBlank { "tunnel open refused" })
        }
        Log.i(TAG, "tunnel open $target")
        return id
    }

    private fun tunnelOp(op: JSONObject, timeoutMs: Int): JSONObject {
        val clean = profile ?: throw IOException("relay stopped")
        val payload = JSONObject().put("k", clean.authKey).put("t", op).toString()
        return parseRelayJson(roundTrip(payload, timeoutMs))
    }

    private fun tunnelRelay(client: Socket, input: InputStream, id: String) {
        val output = client.getOutputStream()
        val closed = AtomicBoolean(false)
        val uploader = pool.submit {
            val buffer = ByteArray(TUNNEL_CHUNK)
            try {
                val stepMs = profile?.coalesceStepMs ?: 0
                val maxMs = profile?.coalesceMaxMs ?: 0
                while (active.get() && !closed.get()) {
                    var read = input.read(buffer)
                    if (read < 0) break
                    if (read == 0) continue
                    if (stepMs > 0 && maxMs > 0 && read < buffer.size) {
                        // Coalesce: wait stepMs slices up to maxMs for more
                        // bytes before one tx op (mhrv-rs coalesce).
                        val deadline = System.currentTimeMillis() + maxMs
                        client.soTimeout = stepMs
                        try {
                            while (read < buffer.size && System.currentTimeMillis() < deadline) {
                                val more = try {
                                    input.read(buffer, read, buffer.size - read)
                                } catch (e: java.net.SocketTimeoutException) { break }
                                if (more < 0) break
                                if (more == 0) break
                                read += more
                                if (input.available() == 0) break
                            }
                        } finally { client.soTimeout = 0 }
                        mhr("debug", "stage=coalesce bytes=$read step=${stepMs}ms max=${maxMs}ms")
                    }
                    val reply = tunnelOp(
                        JSONObject().put("op", "tx").put("id", id)
                            .put("data", Base64.getEncoder().encodeToString(buffer.copyOf(read))),
                        timeoutMs = FETCH_TIMEOUT_MS,
                    )
                    if (!reply.optBoolean("ok")) {
                        Log.w(TAG, "tunnel tx refused: ${reply.optString("e")}")
                        break
                    }
                }
            } catch (e: Exception) {
                Log.d(TAG, "tunnel uploader ended: ${e.message}")
            } finally {
                closed.set(true)
            }
        }
        try {
            while (active.get() && !closed.get()) {
                val reply = tunnelOp(
                    JSONObject().put("op", "rx").put("id", id).put("wait_ms", TUNNEL_RX_WAIT_MS),
                    timeoutMs = TUNNEL_RX_WAIT_MS + 30_000,
                )
                if (!reply.optBoolean("ok")) {
                    val error = reply.optString("e")
                    if (error.isNotBlank()) Log.d(TAG, "tunnel rx ended: $error")
                    break
                }
                val data = reply.optString("data")
                if (data.isNotEmpty()) {
                    output.write(Base64.getDecoder().decode(data))
                    output.flush()
                }
            }
        } catch (e: Exception) {
            Log.d(TAG, "tunnel downloader ended: ${e.message}")
        } finally {
            closed.set(true)
            uploader.cancel(true)
            runCatching { client.shutdownOutput() }
            pool.execute {
                runCatching {
                    tunnelOp(JSONObject().put("op", "close").put("id", id), timeoutMs = 15_000)
                }
            }
        }
    }

    // -- Fronted Apps Script round trip -------------------------------------

    /** Exact HTTP status of a failed relay round trip, for the
     *  in-app test status (never collapsed into a vague failure). */
    private class RelayHttpException(val status: Int, message: String) : IOException(message)

    /**
     * POST [payload] to the fronted exec URL and follow redirects
     * (Apps Script answers 302 to a one-shot googleusercontent
     * echo URL) for up to [MAX_REDIRECT_HOPS] hops, exactly like
     * upstream. Returns
     * the (decompressed) body text; [roundTripWithStatus] also
     * returns the final exact HTTP status.
     */
    private fun roundTrip(payload: String, timeoutMs: Int): String =
        roundTripWithStatus(payload, timeoutMs).first

    private fun roundTripWithStatus(payload: String, timeoutMs: Int): Pair<String, Int> {
        val clean = profile ?: throw IOException("relay stopped")
        val exec = URI(clean.execUrl)
        val isMhr = clean.kind == AppsScriptProfile.KIND_MASTER_HTTP_RELAY
        // Upstream mhrv-rs posts to /macros/s/<id>/exec with NO
        // query. ?hl=en was our addition and is one of the diffs
        // vs the working app; drop it for MHR.
        val execQuery = if (isMhr) null else exec.rawQuery
        Log.i("MHR", "stage=relay-post front=${clean.frontDomain} host=${exec.host} hlEn=false timeoutMs=$timeoutMs ca=mhr-ca.crt caFp=${MitmCa.state(context, PersonalCaKind.MHR).fingerprintSha256.take(23)}")
        var method = "POST"
        var pathAndQuery = exec.rawPath + (execQuery?.let { "?$it" } ?: "")
        var hostHeader = exec.host
        var requestBody: ByteArray? = payload.encodeToByteArray()
        var currentUri = exec
        // Overall deadline across redirect hops + SNI/IP retries:
        // timeoutMs bounds the whole round trip, not each attempt
        // (attempts x 90s pinned lane threads under multi-app load
        // until nothing responded).
        val deadlineMs = System.currentTimeMillis() + timeoutMs
        for (hop in 0..MAX_REDIRECT_HOPS) {
            val remainingMs = (deadlineMs - System.currentTimeMillis()).toInt()
            if (remainingMs <= 0) {
                throw IOException("relay round trip timed out after ${timeoutMs}ms")
            }
            val (status, headers, body) = frontedRequest(
                method = method,
                pathAndQuery = pathAndQuery,
                hostHeader = hostHeader,
                body = requestBody,
                timeoutMs = remainingMs,
            )
            Log.i("MHR", "stage=relay-post hop=$hop status=$status bytes=${body.size}")
            if (status !in REDIRECT_STATUSES) {
                return decodeRelayBody(body, status) to status
            }
            if (hop == MAX_REDIRECT_HOPS) {
                throw RelayHttpException(
                    status,
                    "relay redirect chain exceeded $MAX_REDIRECT_HOPS hops (HTTP $status)",
                )
            }
            val location = headers.firstOrNull { it.first.equals("location", true) }?.second
                ?: throw RelayHttpException(status, "relay redirect without Location (HTTP $status)")
            // Relative Locations resolve against the current URL.
            val target = currentUri.resolve(location)
            Log.i("MHR", "stage=relay-redirect hop=${hop + 1}/$MAX_REDIRECT_HOPS status=$status host=${target.host}")
            currentUri = target
            pathAndQuery = target.rawPath + (target.rawQuery?.let { "?$it" } ?: "")
            hostHeader = target.host ?: exec.host
            if (status == 307 || status == 308) {
                // Method + body are preserved by definition.
            } else {
                method = "GET"
                requestBody = null
            }
        }
        throw IOException("relay redirect loop") // unreachable: hop cap throws above
    }

    private fun decodeRelayBody(body: ByteArray, status: Int): String {
        // >= 400, not >= 500: v20 accepted the 403 HTML login page
        // as a relay reply and ping/fetch then failed downstream
        // (or worse, ping logged ok). Redirects never reach here;
        // roundTrip follows them before decoding. The exact status
        // rides RelayHttpException so the in-app test can show it.
        if (status < 200 || status >= 400) {
            val text = body.decodeToString()
            val hint = if (text.trimStart().startsWith("<")) {
                " html-not-json hint=fronting refusal or deployment access/quota/login page:" +
                    " redeploy Apps Script with access=Anyone, Execute as=Me, new version," +
                    " then update Deployment ID/URL and key. " + MHR_403_GUIDANCE_FA
            } else ""
            throw RelayHttpException(status, "relay returned HTTP $status:$hint ${text.take(200)}")
        }
        val text = body.decodeToString()
        // HTML-wrapped 200: Google sometimes wraps the script's
        // JSON object in an HTML page; extract the object instead
        // of failing the whole fetch as html-not-json.
        val jsonText = extractJsonObject(text) ?: text
        if (profile?.kind == AppsScriptProfile.KIND_MASTER_HTTP_RELAY) {
            // Plain JSON upstream: no {"z":...} envelope for MHR.
            return jsonText
        }
        // {"z": "<base64-gzip>"} envelope when gz:1 was honoured
        // (Zyrln only).
        val envelope = runCatching { JSONObject(jsonText) }.getOrNull()
        val z = envelope?.optString("z").orEmpty()
        if (z.isNotEmpty()) {
            val inflated = GZIPInputStream(Base64.getDecoder().decode(z).inputStream())
                .use { it.readBytes() }
            return inflated.decodeToString()
        }
        return jsonText
    }

    /**
     * The first balanced JSON object inside [text] (HTML-wrapped
     * relay replies), or null when there is none / it does not
     * parse. String- and escape-aware, so braces inside string
     * values never end the object early.
     */
    private fun extractJsonObject(text: String): String? {
        val start = text.indexOf('{')
        if (start < 0) return null
        var depth = 0
        var inString = false
        var escaped = false
        for (i in start until text.length) {
            val c = text[i]
            when {
                escaped -> escaped = false
                inString && c == '\\' -> escaped = true
                c == '"' -> inString = !inString
                inString -> Unit
                c == '{' -> depth++
                c == '}' -> {
                    depth--
                    if (depth == 0) {
                        val candidate = text.substring(start, i + 1)
                        return candidate.takeIf {
                            runCatching { JSONObject(it) }.isSuccess
                        }
                    }
                }
            }
        }
        return null
    }

    private fun parseRelayJson(raw: String): JSONObject {
        val trimmed = raw.trim()
        // HTML-wrapped JSON still counts as JSON (see decodeRelayBody).
        extractJsonObject(trimmed)?.let { return JSONObject(it) }
        if (trimmed.startsWith("<")) {
            val fa = trimmed.contains("دسترسی") || trimmed.contains("مجوز") || trimmed.contains("ورود")
            Log.e(
                "MHR",
                "stage=relay-response FAILED reason=html-not-json faPage=$fa " +
                    "hint=deployment access is not public or quota/login page: redeploy Apps Script with access=Anyone, Execute as=Me, new version, then update Deployment ID/URL and key",
            )
            throw IOException(
                "Apps Script returned HTML instead of JSON — deployment access is not Anyone, or quota/login page. " +
                    "Redeploy with access=Anyone, Execute as=Me (new version) and update the Deployment ID/URL and key. " +
                    MHR_403_GUIDANCE_FA,
            )
        }
        return try {
            JSONObject(trimmed)
        } catch (e: Exception) {
            throw IOException("invalid relay JSON: ${trimmed.take(200)}")
        }
    }

    /**
     * One fronted HTTPS request; returns status, headers, body.
     *
     * MHR tries HTTP/2 first per candidate (upstream), h1 as
     * fallback. Retry round-robins SNI candidates (front domain
     * first, then the rotation pool) across the pinned IPs,
     * whenever an attempt answers >= 400, an HTML page with no
     * extractable JSON object, or a non-JSON body. A 200 whose
     * JSON object is HTML-wrapped is extracted BEFORE the html
     * retry check, so it counts as the JSON reply it is.
     * Redirects are returned untouched for [roundTrip] to follow
     * (the googleusercontent GET goes through this same loop).
     * Every attempt is logged with its proto/sni/ip/status; exhaustion
     * throws with the last exact HTTP status when there was one.
     */
    /** Attempt failure that must not fall back h2 -> h1. */
    private class FrontedAttemptException(message: String) : IOException(message)

    private fun frontedRequest(
        method: String,
        pathAndQuery: String,
        hostHeader: String,
        body: ByteArray?,
        timeoutMs: Int,
    ): Triple<Int, List<Pair<String, String>>, ByteArray> {
        val clean = profile ?: throw IOException("relay stopped")
        val isMhr = clean.kind == AppsScriptProfile.KIND_MASTER_HTTP_RELAY
        val snis = sniCandidates(clean)
        // Upstream MHR dials a pinned Google IP with SNI=front,
        // Host/:authority=script.google.com: 216.239.38.120 FIRST
        // (then the profile google_ip if it differs). Resolving
        // www.google.com locally can land on an edge that answers
        // the Host/SNI split with a Google login HTML page, so
        // resolved addresses only trail the pinned set — and MHR
        // never leaves the pinned set at all.
        val pinned = listOf("216.239.38.120", clean.googleIp)
            .distinct().map { InetAddress.getByName(it) }
        val resolved = if (isMhr) emptyList() else runCatching {
            InetAddress.getAllByName(clean.frontDomain).toList()
        }.getOrDefault(emptyList())
        val addresses = (pinned + resolved).distinctBy { it.hostAddress }
        if (addresses.isEmpty()) throw IOException("cannot resolve front domain ${clean.frontDomain}")
        // Round-robin SNI x IP, capped at 8 attempts total. The old
        // addresses.flatMap{snIs}.take(8) never reached the second
        // IP at all when the SNI pool had >= 8 entries.
        val attemptPlan = buildList {
            var i = 0
            while (size < 8 && i < snis.size) {
                for (address in addresses) {
                    if (size >= 8) break
                    add(snis[i] to address)
                }
                i++
            }
        }
        mhr("debug", "stage=fronted snis=${snis.size} ips=${addresses.map { it.hostAddress }} attempts=${attemptPlan.size} google_ip=${clean.googleIp} verifyTls=${clean.verifyUpstreamTls} proto=${if (isMhr && !h2Disabled) "h2-first" else "http/1.1"}")
        val gen = generation.get()
        var html403 = 0
        var lastError: Exception? = null
        var lastBad: String? = null
        var lastBadStatus: Int? = null
        val deadlineMs = System.currentTimeMillis() + timeoutMs
        for ((attempt, plan) in attemptPlan.withIndex()) {
            if (gen != generation.get()) throw IOException("relay stopped")
            val remainingMs = (deadlineMs - System.currentTimeMillis()).toInt()
            if (remainingMs <= 0) {
                lastError = IOException("fronted relay deadline ${timeoutMs}ms exceeded")
                break
            }
            val (front, address) = plan
            try {
                // Upstream mhrv-rs multiplexes over HTTP/2 when the
                // edge agrees via ALPN (force_http1 defaults false)
                // and only falls back to HTTP/1.1 keep-alive. v23
                // forced ALPN http/1.1 only: every SNI on
                // 216.239.38.120 answered the h1 Host/SNI split
                // with the identical 403 HTML page (17399 bytes,
                // A54 log 13:18) and the script was never hit.
                // So MHR tries h2 first per candidate; a 421 or a
                // transport failure falls back to the exact h1
                // attempt below for the same candidate.
                var proto = "http/1.1"
                var result: Triple<Int, List<Pair<String, String>>, ByteArray>? = null
                if (isMhr && !h2Disabled && clean.upstreamSocks5.isBlank()) {
                    val h2 = frontedH2Attempt(
                        clean, front, address, method, pathAndQuery,
                        hostHeader, body, remainingMs, gen,
                    )
                    if (h2 != null) {
                        proto = h2.first
                        result = h2.second
                    }
                }
                if (result == null) {
                    result = frontedHttp1Attempt(
                        clean, isMhr, front, address, method,
                        pathAndQuery, hostHeader, body, remainingMs,
                    )
                }
                var (status, headers, responseBody) = result
                if (headers.firstOrNull { it.first.equals("content-encoding", true) }
                        ?.second?.contains("gzip", true) == true &&
                    responseBody.isNotEmpty()
                ) {
                    responseBody = GZIPInputStream(responseBody.inputStream()).use { it.readBytes() }
                }
                // Extract the JSON object from an HTML-wrapped 200
                // BEFORE the html retry check: that reply IS the
                // script's JSON, just wrapped by Google.
                if (status in 200..299) {
                    extractJsonObject(responseBody.decodeToString())?.let { extracted ->
                        responseBody = extracted.encodeToByteArray()
                    }
                }
                val trimmed = responseBody.decodeToString().trimStart()
                val html = trimmed.startsWith("<")
                val json = trimmed.startsWith("{")
                val retryable = status !in REDIRECT_STATUSES &&
                    (status < 200 || status >= 400 || html || !json)
                mhr(
                    if (retryable) "warn" else "info",
                    "stage=fronted attempt=${attempt + 1}/${attemptPlan.size} proto=$proto sni=$front " +
                        "ip=${address.hostAddress} status=$status bytes=${responseBody.size} " +
                        "html=$html json=$json" + if (retryable) " retry=next-sni-then-ip" else "",
                )
                if (!retryable) return Triple(status, headers, responseBody)
                if (status == 403 && html && ++html403 >= 2) {
                    // Identical HTML 403 on 2+ SNIs: more SNIs will
                    // not change it. This throw used to sit inside
                    // the attempt try and was swallowed by its own
                    // catch (log: "fail-fast after 2..7" while all 8
                    // attempts x 3 concurrent calls kept burning).
                    throw RelayHttpException(403,
                        "fronted relay 403 HTML on $html403 SNIs (proto=$proto): " +
                        "fronting refusal or deployment access/quota. " + MHR_403_GUIDANCE_FA)
                }
                lastBadStatus = status
                lastBad = "HTTP $status proto=$proto sni=$front ip=${address.hostAddress} html=$html json=$json" +
                    if (html) {
                        " hint=fronting refusal or deployment access/quota/login page. " +
                            MHR_403_GUIDANCE_FA
                    } else ""
            } catch (e: RelayHttpException) {
                throw e
            } catch (e: Exception) {
                if (gen != generation.get()) throw IOException("relay stopped")
                lastError = e
                mhr(
                    "warn",
                    "stage=fronted attempt=${attempt + 1}/${attemptPlan.size} sni=$front " +
                        "ip=${address.hostAddress} FAILED reason=${e.message} retry=next-sni-then-ip",
                )
            }
        }
        val failure = "fronted relay request failed: " +
            (lastBad ?: lastError?.message ?: "no attempt made")
        // Keep the exact HTTP status (e.g. 403) for the in-app test.
        lastBadStatus?.let { throw RelayHttpException(it, failure) }
        throw IOException(failure)
    }

    /**
     * One HTTP/2-first fronted attempt via OkHttp (already an app
     * dependency), mirroring upstream mhrv-rs domain_fronter:
     * TCP to the pinned Google IP, TLS SNI = [front] (the URL host,
     * so OkHttp's Android platform sets SNI + cert check on the
     * front), ALPN [h2, http/1.1], and a network interceptor
     * rewrites Host to [hostHeader] — which OkHttp turns into the
     * h2 :authority (its documented domain-fronting route).
     * Headers stay upstream-exact: content-type + accept-encoding
     * gzip, no User-Agent (removed in the interceptor, after
     * OkHttp's bridge added it), no Accept, no query added.
     * Returns (negotiated protocol, response), or null to fall
     * back to the h1 attempt for this candidate: 421 (sticky-
     * disables h2, upstream-style) or a transport failure.
     * A real HTTP response over negotiated http/1.1 is returned
     * as-is, never replayed manually.
     */
    private fun frontedH2Attempt(
        clean: AppsScriptProfile,
        front: String,
        address: InetAddress,
        method: String,
        pathAndQuery: String,
        hostHeader: String,
        body: ByteArray?,
        timeoutMs: Int,
        gen: Int,
    ): Pair<String, Triple<Int, List<Pair<String, String>>, ByteArray>>? {
        val trustManager: X509TrustManager
        val sslFactory: SSLSocketFactory
        if (clean.verifyUpstreamTls) {
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            tmf.init(null as java.security.KeyStore?)
            trustManager = tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
            sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
        } else {
            trustManager = object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }
            sslFactory = SSLContext.getInstance("TLS")
                .apply { init(null, arrayOf<TrustManager>(trustManager), null) }.socketFactory
        }
        val protectedFactory = object : SocketFactory() {
            override fun createSocket(): Socket = Socket().apply {
                tcpNoDelay = true
                if (!protectSocket(this)) throw IOException("VpnService.protect failed")
            }
            override fun createSocket(host: String, port: Int): Socket =
                createSocket().apply { connect(InetSocketAddress(host, port)) }
            override fun createSocket(
                host: String, port: Int, localHost: InetAddress, localPort: Int,
            ): Socket = createSocket().apply {
                bind(InetSocketAddress(localHost, localPort))
                connect(InetSocketAddress(host, port))
            }
            override fun createSocket(address: InetAddress, port: Int): Socket =
                createSocket().apply { connect(InetSocketAddress(address, port)) }
            override fun createSocket(
                address: InetAddress, port: Int, localAddress: InetAddress, localPort: Int,
            ): Socket = createSocket().apply {
                bind(InetSocketAddress(localAddress, localPort))
                connect(InetSocketAddress(address, port))
            }
        }
        val client = OkHttpClient.Builder()
            .dns(Dns { listOf(address) })
            .socketFactory(protectedFactory)
            .sslSocketFactory(FrontSniSocketFactory(sslFactory, front), trustManager)
            .hostnameVerifier { _, session ->
                !clean.verifyUpstreamTls ||
                    javax.net.ssl.HttpsURLConnection.getDefaultHostnameVerifier()
                        .verify(front, session)
            }
            .protocols(listOf(Protocol.HTTP_2, Protocol.HTTP_1_1))
            .followRedirects(false)
            .followSslRedirects(false)
            .retryOnConnectionFailure(false)
            .connectTimeout(minOf(CONNECT_TIMEOUT_MS, timeoutMs).toLong(), TimeUnit.MILLISECONDS)
            .readTimeout(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
            .writeTimeout(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
            .callTimeout(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
            .addNetworkInterceptor { chain ->
                chain.proceed(
                    chain.request().newBuilder()
                        .removeHeader("User-Agent")
                        .build(),
                )
            }
            .build()
        val path = if (pathAndQuery.startsWith("/")) pathAndQuery else "/$pathAndQuery"
        val request = Request.Builder()
            .url("https://$hostHeader$path")
            .header("Accept-Encoding", "gzip")
            .method(
                method,
                body?.toRequestBody("application/json".toMediaType()),
            )
            .build()
        return try {
            client.newCall(request).execute().use { response ->
                val proto = response.protocol.toString()
                if (response.code == 421) {
                    // Edge refused the :authority/SNI split before
                    // Apps Script: sticky-disable h2 (upstream),
                    // replay this candidate over h1.
                    h2Disabled = true
                    mhr("warn", "stage=fronted-h2 sni=$front ip=${address.hostAddress} status=421 fallback=http1 h2=disabled")
                    return null
                }
                val bytes = response.body.byteStream().use { input ->
                    val out = ByteArrayOutputStream()
                    val buf = ByteArray(64 * 1024)
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        out.write(buf, 0, n)
                        if (out.size() > MAX_RELAY_BODY) {
                            throw FrontedAttemptException("relay response body too large")
                        }
                    }
                    out.toByteArray()
                }
                proto to Triple(
                    response.code,
                    response.headers.map { it.first to it.second },
                    bytes,
                )
            }
        } catch (e: FrontedAttemptException) {
            throw e
        } catch (e: IOException) {
            if (gen != generation.get()) throw IOException("relay stopped")
            mhr("warn", "stage=fronted-h2 sni=$front ip=${address.hostAddress} FAILED reason=${e.message} fallback=http1")
            null
        } finally {
            client.dispatcher.executorService.shutdown()
            client.connectionPool.evictAll()
        }
    }

    /** Exact upstream h1 attempt: ALPN http/1.1 only, head is
     *  POST path / Host / Content-Type / Content-Length /
     *  Accept-Encoding / Connection. No Accept, no User-Agent. */
    private fun frontedHttp1Attempt(
        clean: AppsScriptProfile,
        isMhr: Boolean,
        front: String,
        address: InetAddress,
        method: String,
        pathAndQuery: String,
        hostHeader: String,
        body: ByteArray?,
        timeoutMs: Int,
    ): Triple<Int, List<Pair<String, String>>, ByteArray> {
        var raw: Socket? = null
        try {
            raw = if (clean.upstreamSocks5.isNotBlank()) {
                dialUpstream(address.hostAddress, 443)
            } else {
                Socket().apply {
                    tcpNoDelay = true
                    if (!protectSocket(this)) throw IOException("VpnService.protect failed")
                    connect(
                        InetSocketAddress(address, 443),
                        minOf(CONNECT_TIMEOUT_MS, timeoutMs),
                    )
                }
            }
            val factory = if (clean.verifyUpstreamTls) {
                SSLSocketFactory.getDefault() as SSLSocketFactory
            } else {
                val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
                    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
                    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
                    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
                })
                SSLContext.getInstance("TLS").apply { init(null, trustAll, null) }.socketFactory
            }
            val tls = factory.createSocket(raw, front, 443, true) as SSLSocket
            tls.useClientMode = true
            tls.sslParameters = tls.sslParameters.apply {
                endpointIdentificationAlgorithm = if (clean.verifyUpstreamTls) "HTTPS" else null
                serverNames = listOf(SNIHostName(front))
                if (android.os.Build.VERSION.SDK_INT >= 29) {
                    applicationProtocols = arrayOf("http/1.1")
                }
            }
            tls.soTimeout = timeoutMs
            tls.startHandshake()
            val head = StringBuilder()
            head.append("$method $pathAndQuery HTTP/1.1\r\n")
            head.append("Host: $hostHeader\r\n")
            if (!isMhr) {
                head.append("User-Agent: ZedSecure\r\n")
                head.append("Accept: application/json\r\n")
            }
            if (body != null) {
                head.append("Content-Type: application/json\r\n")
                head.append("Content-Length: ${body.size}\r\n")
            }
            head.append("Accept-Encoding: gzip\r\n")
            head.append(
                if (isMhr) "Connection: keep-alive\r\n\r\n"
                else "Connection: close\r\n\r\n",
            )
            tls.outputStream.write(head.toString().encodeToByteArray())
            if (body != null) tls.outputStream.write(body)
            tls.outputStream.flush()
            val input = BufferedInputStream(tls.inputStream)
            val responseHead = readHttpHead(input)
                ?: throw IOException("relay closed without a response")
            val status = responseHead.firstLine.split(' ').getOrNull(1)?.toIntOrNull()
                ?: throw IOException("bad relay status line: ${responseHead.firstLine}")
            var responseBody = readHttpBody(input, responseHead, cap = MAX_RELAY_BODY)
                ?: throw IOException("relay response body truncated")
            if (responseBody.isEmpty() && responseHead.header("content-length") == null &&
                responseHead.header("transfer-encoding") == null && status !in REDIRECT_STATUSES &&
                responseHead.header("connection")?.contains("keep-alive", true) != true
            ) {
                responseBody = input.readBytes().take(MAX_RELAY_BODY).toByteArray()
            }
            runCatching { tls.close() }
            return Triple(status, responseHead.headers, responseBody)
        } catch (e: Exception) {
            runCatching { raw?.close() }
            throw e
        }
    }

    // -- HTTP parsing helpers ------------------------------------------------

    private class HttpHead(val firstLine: String, val headers: List<Pair<String, String>>) {
        fun header(name: String): String? =
            headers.firstOrNull { it.first.equals(name, true) }?.second
    }

    private fun readHttpHead(input: InputStream): HttpHead? {
        val lines = mutableListOf<String>()
        var total = 0
        while (true) {
            val line = readLine(input) ?: return null
            total += line.length
            if (total > MAX_HEAD_BYTES) return null
            if (line.isEmpty()) break
            lines += line
        }
        if (lines.isEmpty()) return null
        val headers = lines.drop(1).mapNotNull { line ->
            val colon = line.indexOf(':')
            if (colon <= 0) null else line.substring(0, colon).trim() to line.substring(colon + 1).trim()
        }
        return HttpHead(lines.first(), headers)
    }

    private fun readLine(input: InputStream): String? {
        val out = ByteArrayOutputStream()
        while (true) {
            val b = input.read()
            if (b < 0) return if (out.size() == 0) null else out.toString("ISO-8859-1").trimEnd('\r')
            if (b == '\n'.code) return out.toString("ISO-8859-1").trimEnd('\r')
            out.write(b)
            if (out.size() > MAX_HEAD_BYTES) return null
        }
    }

    /** Content-Length / chunked body; empty when neither is present. */
    private fun readHttpBody(
        input: InputStream,
        head: HttpHead,
        cap: Int = MAX_PROXY_BODY,
    ): ByteArray? {
        if (head.header("transfer-encoding")?.contains("chunked", true) == true) {
            val out = ByteArrayOutputStream()
            while (true) {
                val sizeLine = readLine(input) ?: return null
                val size = sizeLine.substringBefore(';').trim().toIntOrNull(16) ?: return null
                if (size == 0) {
                    // Trailer part ends with a blank line.
                    while (true) {
                        val trailer = readLine(input) ?: return null
                        if (trailer.isEmpty()) break
                    }
                    return out.toByteArray()
                }
                if (out.size() + size > cap) return null
                val chunk = readExactly(input, size) ?: return null
                out.write(chunk)
                readLine(input) ?: return null // CRLF after chunk
            }
        }
        val length = head.header("content-length")?.toIntOrNull() ?: return ByteArray(0)
        if (length < 0 || length > cap) return null
        if (length == 0) return ByteArray(0)
        return readExactly(input, length)
    }

    private fun readExactly(input: InputStream, count: Int): ByteArray? {
        if (count == 0) return ByteArray(0)
        val out = ByteArray(count)
        var offset = 0
        while (offset < count) {
            val read = input.read(out, offset, count - offset)
            if (read < 0) return null
            offset += read
        }
        return out
    }

    private fun reasonPhrase(status: Int): String = when (status) {
        200 -> "OK"; 201 -> "Created"; 204 -> "No Content"
        301 -> "Moved Permanently"; 302 -> "Found"; 303 -> "See Other"
        304 -> "Not Modified"; 307 -> "Temporary Redirect"; 308 -> "Permanent Redirect"
        400 -> "Bad Request"; 401 -> "Unauthorized"; 403 -> "Forbidden"
        404 -> "Not Found"; 405 -> "Method Not Allowed"; 429 -> "Too Many Requests"
        500 -> "Internal Server Error"; 501 -> "Not Implemented"
        502 -> "Bad Gateway"; 503 -> "Service Unavailable"; 504 -> "Gateway Timeout"
        else -> "Status"
    }

    private companion object {
        const val TAG = "AppsScript"
        const val MAX_REDIRECT_HOPS = 5
        const val CONNECT_TIMEOUT_MS = 4_000
        const val HANDSHAKE_TIMEOUT_MS = 15_000
        const val FETCH_TIMEOUT_MS = 90_000
        // Multi-app MITM lane bounds (see acceptLoop/relayHttp).
        const val MAX_CLIENTS = 512
        const val CLIENT_IDLE_TIMEOUT_MS = 60_000
        const val TUNNEL_OPEN_TIMEOUT_MS = 45_000
        const val TUNNEL_RX_WAIT_MS = 2_000
        const val TUNNEL_CHUNK = 64 * 1024
        const val MAX_HEAD_BYTES = 64 * 1024
        const val MAX_PROXY_BODY = 32 * 1024 * 1024
        const val MAX_RELAY_BODY = 48 * 1024 * 1024
        val REDIRECT_STATUSES = setOf(301, 302, 303, 307, 308)
        val STUN_PORTS = setOf(3478, 5349, 19302)
        val DOH_HOSTS = setOf(
            "cloudflare-dns.com", "dns.google", "dns.quad9.net", "doh.opendns.com",
            "dns.adguard-dns.com", "mozilla.cloudflare-dns.com",
        )
        val REQUEST_SKIP_HEADERS = setOf(
            "host", "connection", "proxy-connection", "proxy-authorization",
            "content-length", "transfer-encoding", "accept-encoding", "keep-alive",
        )
        val RESPONSE_SKIP_HEADERS = setOf(
            "content-length", "transfer-encoding", "connection", "content-encoding", "keep-alive",
        )
    }
}

/**
 * v25 root cause: OkHttp derives the h2 :authority from the URL
 * host, NOT from a rewritten Host header. v24 put the front
 * (www.google.com) in the URL and rewrote Host in an interceptor,
 * so Google routed by :authority=www.google.com and answered its
 * own 403 HTML (17399 bytes, every SNI, h1 and h2) — the script
 * was never hit. Upstream mhrv-rs sets :authority=script.google.com
 * with TLS SNI=front. So: URL host = script/redirect host, and
 * this factory forces SNI=front on every socket OkHttp creates,
 * overriding the SNI OkHttp sets from the URL host, before the
 * handshake starts.
 */
private class FrontSniSocketFactory(
    private val delegate: SSLSocketFactory,
    private val front: String,
) : SSLSocketFactory() {
    override fun getDefaultCipherSuites(): Array<String> = delegate.getDefaultCipherSuites()
    override fun getSupportedCipherSuites(): Array<String> = delegate.getSupportedCipherSuites()
    override fun createSocket(): Socket = wrap(delegate.createSocket())
    override fun createSocket(host: String, port: Int): Socket = wrap(delegate.createSocket(host, port))
    override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket =
        wrap(delegate.createSocket(host, port, localHost, localPort))
    override fun createSocket(address: InetAddress, port: Int): Socket =
        wrap(delegate.createSocket(address, port))
    override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress, localPort: Int): Socket =
        wrap(delegate.createSocket(address, port, localAddress, localPort))
    override fun createSocket(s: Socket, host: String, port: Int, autoClose: Boolean): Socket =
        wrap(delegate.createSocket(s, host, port, autoClose))
    private fun wrap(socket: Socket): Socket =
        if (socket is SSLSocket) FrontSniSocket(socket, front) else socket
}

private class FrontSniSocket(
    private val d: SSLSocket,
    private val front: String,
) : SSLSocket() {
    private fun forceFrontSni() {
        runCatching {
            d.setSSLParameters(d.getSSLParameters().apply {
                serverNames = listOf(SNIHostName(front))
                endpointIdentificationAlgorithm = null
            })
        }
    }
    override fun startHandshake() { forceFrontSni(); d.startHandshake() }
    override fun setSSLParameters(params: javax.net.ssl.SSLParameters?) {
        d.setSSLParameters(params?.apply {
            serverNames = listOf(SNIHostName(front))
            endpointIdentificationAlgorithm = null
        })
    }
    override fun getSSLParameters(): javax.net.ssl.SSLParameters = d.getSSLParameters()
    override fun getSupportedCipherSuites(): Array<String> = d.getSupportedCipherSuites()
    override fun getEnabledCipherSuites(): Array<String> = d.getEnabledCipherSuites()
    override fun setEnabledCipherSuites(suites: Array<String>?) { d.setEnabledCipherSuites(suites) }
    override fun getSupportedProtocols(): Array<String> = d.getSupportedProtocols()
    override fun getEnabledProtocols(): Array<String> = d.getEnabledProtocols()
    override fun setEnabledProtocols(protocols: Array<String>?) { d.setEnabledProtocols(protocols) }
    override fun getSession(): javax.net.ssl.SSLSession = d.getSession()
    override fun addHandshakeCompletedListener(listener: javax.net.ssl.HandshakeCompletedListener?) =
        d.addHandshakeCompletedListener(listener)
    override fun removeHandshakeCompletedListener(listener: javax.net.ssl.HandshakeCompletedListener?) =
        d.removeHandshakeCompletedListener(listener)
    override fun setUseClientMode(mode: Boolean) { d.setUseClientMode(mode) }
    override fun getUseClientMode(): Boolean = d.getUseClientMode()
    override fun setNeedClientAuth(need: Boolean) { d.setNeedClientAuth(need) }
    override fun getNeedClientAuth(): Boolean = d.getNeedClientAuth()
    override fun setWantClientAuth(want: Boolean) { d.setWantClientAuth(want) }
    override fun getWantClientAuth(): Boolean = d.getWantClientAuth()
    override fun setEnableSessionCreation(flag: Boolean) { d.setEnableSessionCreation(flag) }
    override fun getEnableSessionCreation(): Boolean = d.getEnableSessionCreation()
    override fun getApplicationProtocol(): String? =
        if (android.os.Build.VERSION.SDK_INT >= 29) d.getApplicationProtocol() else null
    override fun getHandshakeSession(): javax.net.ssl.SSLSession? =
        if (android.os.Build.VERSION.SDK_INT >= 24) d.getHandshakeSession() else null
    // Socket delegation
    override fun connect(endpoint: java.net.SocketAddress?) = d.connect(endpoint)
    override fun connect(endpoint: java.net.SocketAddress?, timeout: Int) = d.connect(endpoint, timeout)
    override fun bind(bindpoint: java.net.SocketAddress?) = d.bind(bindpoint)
    override fun getInetAddress(): InetAddress? = d.getInetAddress()
    override fun getLocalAddress(): InetAddress? = d.getLocalAddress()
    override fun getPort(): Int = d.getPort()
    override fun getLocalPort(): Int = d.getLocalPort()
    override fun getRemoteSocketAddress(): java.net.SocketAddress? = d.getRemoteSocketAddress()
    override fun getLocalSocketAddress(): java.net.SocketAddress? = d.getLocalSocketAddress()
    override fun getChannel(): java.nio.channels.SocketChannel? = d.getChannel()
    override fun getInputStream(): InputStream = d.getInputStream()
    override fun getOutputStream(): OutputStream = d.getOutputStream()
    override fun setTcpNoDelay(on: Boolean) { d.setTcpNoDelay(on) }
    override fun getTcpNoDelay(): Boolean = d.getTcpNoDelay()
    override fun setSoLinger(on: Boolean, linger: Int) = d.setSoLinger(on, linger)
    override fun getSoLinger(): Int = d.getSoLinger()
    override fun sendUrgentData(data: Int) = d.sendUrgentData(data)
    override fun setOOBInline(on: Boolean) { d.setOOBInline(on) }
    override fun getOOBInline(): Boolean = d.getOOBInline()
    override fun setSoTimeout(timeout: Int) { d.setSoTimeout(timeout) }
    override fun getSoTimeout(): Int = d.getSoTimeout()
    override fun setSendBufferSize(size: Int) { d.setSendBufferSize(size) }
    override fun getSendBufferSize(): Int = d.getSendBufferSize()
    override fun setReceiveBufferSize(size: Int) { d.setReceiveBufferSize(size) }
    override fun getReceiveBufferSize(): Int = d.getReceiveBufferSize()
    override fun setKeepAlive(on: Boolean) { d.setKeepAlive(on) }
    override fun getKeepAlive(): Boolean = d.getKeepAlive()
    override fun setTrafficClass(tc: Int) { d.setTrafficClass(tc) }
    override fun getTrafficClass(): Int = d.getTrafficClass()
    override fun setReuseAddress(on: Boolean) { d.setReuseAddress(on) }
    override fun getReuseAddress(): Boolean = d.getReuseAddress()
    override fun close() = d.close()
    override fun shutdownInput() = d.shutdownInput()
    override fun shutdownOutput() = d.shutdownOutput()
    override fun toString(): String = d.toString()
    override fun isConnected(): Boolean = d.isConnected()
    override fun isBound(): Boolean = d.isBound()
    override fun isClosed(): Boolean = d.isClosed()
    override fun isInputShutdown(): Boolean = d.isInputShutdown()
    override fun isOutputShutdown(): Boolean = d.isOutputShutdown()
    override fun setPerformancePreferences(connectionTime: Int, latency: Int, bandwidth: Int) =
        d.setPerformancePreferences(connectionTime, latency, bandwidth)
}

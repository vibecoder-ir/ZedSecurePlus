package dev.cluvex.zedsecure.core

import android.content.Context
import dev.cluvex.zedsecure.core.AppLog as Log
import dev.cluvex.zedsecure.domain.config.AppsScriptProfile
import dev.cluvex.zedsecure.domain.config.LocalProxyAuth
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
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.zip.GZIPInputStream
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import org.json.JSONArray
import org.json.JSONObject

/**
 * Google Apps Script relay data plane (Zyrln / MasterHttpRelay),
 * ported from zyrln's relay/appscript/relay.go + relay/tunnel.
 *
 * Wire protocol: POST JSON to the domain-fronted exec URL — TLS to
 * the front domain (default www.google.com, SNI + hostname check on
 * the front), HTTP Host script.google.com, path /macros/s/<id>/exec.
 * Apps Script answers 302 to a one-shot googleusercontent URL, which
 * is GET-fetched the same fronted way. Responses may arrive as a
 * {"z": base64-gzip} envelope when the request asked gz:1.
 *
 * Two modes, chosen per profile (auto = tunnel, then fetch):
 *  - tunnel (Zyrln with a VPS/Cloudflare exit): raw TCP via
 *    {"k","t":{op:open|tx|rx|close,id,target,data(base64),wait_ms}}.
 *    Any TCP destination works; HTTPS stays end-to-end encrypted.
 *    Polling rx makes it high-latency by design (~1-2s round trips).
 *  - fetch (MasterHttpRelay / no exit): one HTTP request per call,
 *    {"k","m","u","h","b"(base64),"r":false,"gz":1} ->
 *    {"s","h","b"(base64)}. HTTPS is terminated locally with a leaf
 *    from the personal MITM CA (MitmCa), so the CA must be installed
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

    val isRunning: Boolean get() = active.get()

    fun start(profile: AppsScriptProfile, socksPort: Int, httpPort: Int): Boolean {
        stop()
        val clean = profile.normalized()
        Log.i("MHR", "stage=start kind=${clean.kind} mode=${clean.mode} front=${clean.frontDomain} socks=127.0.0.1:$socksPort http=127.0.0.1:$httpPort valid=${clean.isValid}")
        if (!clean.isValid) {
            Log.e("MHR", "stage=config FAILED: no usable deployment id / auth key — check deployment URL/ID and AUTH_KEY")
            onStopped("Apps Script profile has no usable deployment id / auth key")
            return false
        }
        this.profile = clean
        this.socksPort = socksPort
        tunnelUnavailable = null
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
        pool.execute {
            runCatching {
                val reply = roundTrip(
                    JSONObject().put("k", clean.authKey)
                        .put("t", JSONObject().put("op", "ping")).toString(),
                    timeoutMs = 30_000,
                )
                Log.i("MHR", "stage=ping ok replyBytes=${reply.length}")
            }.onFailure { Log.e("MHR", "stage=ping FAILED: ${it.message}") }
        }
        return true
    }

    /** Real traffic proof (SOCKS CONNECT + HEAD), like Firefox. */
    fun awaitReady(timeoutMs: Int = 60_000): Boolean =
        active.get() && TunnelReadiness.verify(socksPort, timeoutMs)

    @Synchronized
    fun stop() {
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
            clients += client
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
        Log.i("MHR", "stage=connect target=$host:$port mode=${clean.mode}")
        if (port == 853) {
            // Private DNS (DoT) cannot ride the fetch relay and must
            // never be sent to family/853: refuse fast so Android
            // falls back to plain DNS through the TUN dns-module.
            Log.w("MHR", "stage=dns refusing DoT $host:853 (fetch relay is HTTP-only; use plain DNS, not family/853)")
            reply(false); return
        }
        val wantTunnel = clean.mode == AppsScriptProfile.MODE_TUNNEL ||
            (clean.mode == AppsScriptProfile.MODE_AUTO && tunnelUnavailable == null)
        if (wantTunnel) {
            val session = runCatching { tunnelOpen(host, port) }
            session.onSuccess { id ->
                reply(true)
                tunnelRelay(client, input, id)
                return
            }
            val reason = session.exceptionOrNull()?.message ?: "tunnel open failed"
            if (clean.mode == AppsScriptProfile.MODE_TUNNEL) {
                Log.e("MHR", "stage=tunnel-open FAILED target=$host:$port reason=$reason")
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
            val sslContext = MitmCa.serverContext(context, host)
            if (sslContext == null) {
                Log.e("MITM", "stage=ca FAILED target=$host reason=no-personal-ca hint=generate CA in MITM sheet, export mycert.crt, install as Android CA certificate")
                return
            }
            val tls = sslContext.socketFactory.createSocket(client, host, port, true) as SSLSocket
            tls.useClientMode = false
            tls.soTimeout = HANDSHAKE_TIMEOUT_MS
            runCatching { tls.startHandshake() }
                .onFailure {
                    Log.e("MITM", "stage=tls-handshake FAILED target=$host reason=${it.message} hint=CA not trusted by this app/browser — install mycert.crt as Android CA certificate (Settings > Security > Install from device storage > CA certificate); apps with pinning will still fail")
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
            .put("h", JSONObject(headers))
            .put("r", false)
            .put("gz", 1)
        if (body.isNotEmpty()) {
            payload.put("b", Base64.getEncoder().encodeToString(body))
            headers.entries.firstOrNull { it.key.equals("content-type", true) }
                ?.let { payload.put("ct", it.value) }
        }
        val raw = roundTrip(payload.toString(), timeoutMs = FETCH_TIMEOUT_MS)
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
                while (active.get() && !closed.get()) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    if (read == 0) continue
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

    /**
     * POST [payload] to the fronted exec URL and follow the one 302
     * to the googleusercontent echo URL, exactly like relay.go.
     * Returns the (decompressed) response body text.
     */
    private fun roundTrip(payload: String, timeoutMs: Int): String {
        val clean = profile ?: throw IOException("relay stopped")
        val exec = URI(clean.execUrl)
        Log.i("MHR", "stage=relay-post front=${clean.frontDomain} host=${exec.host} timeoutMs=$timeoutMs caFp=${MitmCa.state(context).fingerprintSha256.take(23)}")
        val first = frontedRequest(
            method = "POST",
            pathAndQuery = exec.rawPath + (exec.rawQuery?.let { "?$it" } ?: ""),
            hostHeader = exec.host,
            body = payload.encodeToByteArray(),
            timeoutMs = timeoutMs,
        )
        val (status, headers, body) = first
        Log.i("MHR", "stage=relay-post status=$status bytes=${body.size}")
        if (status in REDIRECT_STATUSES) {
            val location = headers.firstOrNull { it.first.equals("location", true) }?.second
                ?: throw IOException("relay redirect without Location (HTTP $status)")
            val target = URI(location)
            val second = frontedRequest(
                method = "GET",
                pathAndQuery = target.rawPath + (target.rawQuery?.let { "?$it" } ?: ""),
                hostHeader = target.host ?: exec.host,
                body = null,
                timeoutMs = timeoutMs,
            )
            return decodeRelayBody(second.third, second.first)
        }
        return decodeRelayBody(body, status)
    }

    private fun decodeRelayBody(body: ByteArray, status: Int): String {
        if (status < 200 || status >= 500) {
            throw IOException("relay returned HTTP $status: ${body.decodeToString().take(200)}")
        }
        val text = body.decodeToString()
        // {"z": "<base64-gzip>"} envelope when gz:1 was honoured.
        val envelope = runCatching { JSONObject(text) }.getOrNull()
        val z = envelope?.optString("z").orEmpty()
        if (z.isNotEmpty()) {
            val inflated = GZIPInputStream(Base64.getDecoder().decode(z).inputStream())
                .use { it.readBytes() }
            return inflated.decodeToString()
        }
        return text
    }

    private fun parseRelayJson(raw: String): JSONObject {
        val trimmed = raw.trim()
        if (trimmed.startsWith("<")) {
            val fa = trimmed.contains("دسترسی") || trimmed.contains("مجوز") || trimmed.contains("ورود")
            Log.e(
                "MHR",
                "stage=relay-response FAILED reason=html-not-json faPage=$fa " +
                    "hint=deployment access is not public or quota/login page: redeploy Apps Script with access=Anyone, new version, then update URL/key",
            )
            throw IOException(
                "Apps Script returned HTML instead of JSON — deployment access is not Anyone, or quota/login page. " +
                    "Redeploy with access=Anyone (new version) and update the URL/key. " +
                    "دسترسی دیپلوی روی Anyone نیست یا سهمیه/صفحه ورود است؛ دوباره با دسترسی Anyone منتشر کن.",
            )
        }
        return try {
            JSONObject(trimmed)
        } catch (e: Exception) {
            throw IOException("invalid relay JSON: ${trimmed.take(200)}")
        }
    }

    /** One fronted HTTPS request; returns status, headers, body. */
    private fun frontedRequest(
        method: String,
        pathAndQuery: String,
        hostHeader: String,
        body: ByteArray?,
        timeoutMs: Int,
    ): Triple<Int, List<Pair<String, String>>, ByteArray> {
        val clean = profile ?: throw IOException("relay stopped")
        val front = clean.frontDomain
        var lastError: Exception? = null
        // Upstream MHR dials a pinned Google IP (google_ip
        // 216.239.38.120) with SNI=front, Host=script.google.com.
        // Resolving www.google.com locally can land on an edge that
        // answers the Host/SNI split with a Google login HTML page
        // (A54 log: relay ping returned fa HTML, script never hit).
        val pinned = if (front == "www.google.com") listOf(
            "216.239.38.120", "216.239.36.120", "216.239.34.120", "216.239.32.120",
        ).map { InetAddress.getByName(it) } else emptyList()
        val resolved = runCatching { InetAddress.getAllByName(front).toList() }.getOrDefault(emptyList())
        val addresses = (pinned + resolved).distinctBy { it.hostAddress }
        if (addresses.isEmpty()) throw IOException("cannot resolve front domain $front")
        for (address in addresses) {
            var raw: Socket? = null
            try {
                raw = Socket()
                raw.tcpNoDelay = true
                if (!protectSocket(raw)) throw IOException("VpnService.protect failed")
                raw.connect(InetSocketAddress(address, 443), CONNECT_TIMEOUT_MS)
                val tls = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                    .createSocket(raw, front, 443, true) as SSLSocket
                tls.useClientMode = true
                tls.sslParameters = tls.sslParameters.apply {
                    endpointIdentificationAlgorithm = "HTTPS"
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
                head.append("User-Agent: ZedSecure\r\n")
                head.append("Accept: application/json\r\n")
                head.append("Accept-Encoding: gzip\r\n")
                if (body != null) {
                    head.append("Content-Type: application/json\r\n")
                    head.append("Content-Length: ${body.size}\r\n")
                }
                head.append("Connection: close\r\n\r\n")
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
                    responseHead.header("transfer-encoding") == null && status !in REDIRECT_STATUSES
                ) {
                    // Connection: close with no length: body runs to EOF.
                    responseBody = input.readBytes().take(MAX_RELAY_BODY).toByteArray()
                }
                if (responseHead.header("content-encoding")?.contains("gzip", true) == true &&
                    responseBody.isNotEmpty()
                ) {
                    responseBody = GZIPInputStream(responseBody.inputStream()).use { it.readBytes() }
                }
                runCatching { tls.close() }
                return Triple(status, responseHead.headers, responseBody)
            } catch (e: Exception) {
                lastError = e
                runCatching { raw?.close() }
            }
        }
        throw IOException("fronted relay request failed: ${lastError?.message}")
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
        const val CONNECT_TIMEOUT_MS = 10_000
        const val HANDSHAKE_TIMEOUT_MS = 15_000
        const val FETCH_TIMEOUT_MS = 90_000
        const val TUNNEL_OPEN_TIMEOUT_MS = 45_000
        const val TUNNEL_RX_WAIT_MS = 2_000
        const val TUNNEL_CHUNK = 64 * 1024
        const val MAX_HEAD_BYTES = 64 * 1024
        const val MAX_PROXY_BODY = 32 * 1024 * 1024
        const val MAX_RELAY_BODY = 48 * 1024 * 1024
        val REDIRECT_STATUSES = setOf(301, 302, 303, 307, 308)
        val REQUEST_SKIP_HEADERS = setOf(
            "host", "connection", "proxy-connection", "proxy-authorization",
            "content-length", "transfer-encoding", "accept-encoding", "keep-alive",
        )
        val RESPONSE_SKIP_HEADERS = setOf(
            "content-length", "transfer-encoding", "connection", "content-encoding", "keep-alive",
        )
    }
}

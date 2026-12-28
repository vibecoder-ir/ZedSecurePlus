package dev.cluvex.zedsecure.domain.config

/** A subscription URL that must never be fetched (see [SubscriptionUrlGuard]). */
class SubscriptionUrlException(message: String) : IllegalArgumentException(message)

/**
 * SSRF guard for subscription fetches. The initial URL and every
 * redirect hop must pass [validate]:
 * - https only (`http://` is rejected with an explicit error, matching
 *   the cleartext-off network security config);
 * - no `localhost`, `*.localhost` or `*.local` hosts;
 * - no literal private / loopback / link-local / CGNAT / multicast /
 *   reserved IPs, including non-canonical IPv4 forms (`127.1`,
 *   `0x7f000001`, a bare integer) and IPv4-mapped IPv6.
 *
 * Hostnames that merely resolve to a private address (DNS rebinding)
 * are out of scope for this literal check.
 */
object SubscriptionUrlGuard {
    fun validate(url: String): String {
        val trimmed = url.trim()
        val schemeEnd = trimmed.indexOf("://")
        if (schemeEnd <= 0) {
            throw SubscriptionUrlException("subscription URL must be an https:// address")
        }
        val scheme = trimmed.substring(0, schemeEnd).lowercase()
        if (scheme == "http") {
            throw SubscriptionUrlException(
                "http:// subscription URLs are not allowed (cleartext is blocked); use the https:// address",
            )
        }
        if (scheme != "https") {
            throw SubscriptionUrlException("subscription URL must be an https:// address")
        }
        val host = hostOf(trimmed.substring(schemeEnd + 3))
            ?: throw SubscriptionUrlException("subscription URL has no host")
        validateHost(host)
        return trimmed
    }

    fun validateHost(rawHost: String) {
        val host = rawHost.trim().trimEnd('.').lowercase()
        if (host.isEmpty()) throw SubscriptionUrlException("subscription URL has no host")
        if (host == "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) {
            throw SubscriptionUrlException("subscription URL host '$host' is a local address and is not allowed")
        }
        val ip = parseIpLiteral(host) ?: return // a hostname, not a literal
        if (isNonPublic(ip)) {
            throw SubscriptionUrlException("subscription URL host '$host' is a private/local address and is not allowed")
        }
    }

    /** Resolve a redirect [location] against [current], then validate the hop. */
    fun resolveRedirect(current: String, location: String): String {
        val loc = location.trim()
        if (loc.isEmpty()) throw SubscriptionUrlException("subscription redirect has no target")
        val schemeEnd = current.indexOf("://")
        val scheme = current.substring(0, schemeEnd)
        val authorityAndPath = current.substring(schemeEnd + 3)
        val authority = authorityAndPath.substringBefore('/').substringBefore('?').substringBefore('#')
        val resolved = when {
            loc.contains("://") -> loc
            loc.startsWith("//") -> "$scheme:$loc"
            loc.startsWith("/") -> "$scheme://$authority$loc"
            loc.startsWith("?") -> current.substringBefore('?').substringBefore('#') + loc
            else -> {
                val path = authorityAndPath.substringAfter('/', "")
                    .substringBefore('?').substringBefore('#')
                val dir = path.substringBeforeLast('/', "")
                "$scheme://$authority/" + (if (dir.isEmpty()) loc else "$dir/$loc")
            }
        }
        return validate(resolved)
    }

    private fun hostOf(authorityAndPath: String): String? {
        var authority = authorityAndPath.substringBefore('/').substringBefore('?').substringBefore('#')
        if (authority.isEmpty()) return null
        authority = authority.substringAfterLast('@') // strip userinfo
        if (authority.startsWith("[")) {
            val end = authority.indexOf(']')
            if (end <= 1) return null
            return authority.substring(1, end)
        }
        return authority.substringBefore(':').takeIf { it.isNotEmpty() }
    }

    /**
     * IP literal as 4 (IPv4) or 16 (IPv6) bytes, or null when [host]
     * is not a literal. IPv4 accepts inet_aton forms: 1–4 parts, each
     * decimal / octal (leading 0) / hex (0x), last part spanning the
     * remaining bytes.
     */
    internal fun parseIpLiteral(host: String): ByteArray? {
        if (host.contains(':')) return parseIpv6(host)
        val parts = host.split('.')
        if (parts.size > 4) return null
        val values = parts.map { parseIpv4Part(it) ?: return null }
        if (values.any { it < 0 }) return null
        for (i in 0 until values.size - 1) if (values[i] > 255) return null
        val lastMax = when (values.size) {
            1 -> 0xFFFF_FFFFL
            2 -> 0xFF_FFFFL
            3 -> 0xFFFFL
            else -> 0xFFL
        }
        if (values.last() > lastMax) return null
        val out = ByteArray(4)
        for (i in 0 until values.size - 1) out[i] = values[i].toByte()
        var last = values.last()
        for (i in 3 downTo values.size - 1) {
            out[i] = (last and 0xFF).toByte()
            last = last shr 8
        }
        return out
    }

    private fun parseIpv4Part(part: String): Long? {
        if (part.isEmpty()) return null
        val (digits, radix) = when {
            part.startsWith("0x") || part.startsWith("0X") -> part.substring(2) to 16
            part.length > 1 && part.startsWith("0") -> part to 8
            else -> part to 10
        }
        if (digits.isEmpty()) return null
        return digits.toLongOrNull(radix)
    }

    private fun parseIpv6(host: String): ByteArray? {
        var text = host.substringBefore('%') // drop zone id
        // Embedded IPv4 tail, e.g. ::ffff:127.0.0.1
        if (text.contains('.')) {
            val colon = text.lastIndexOf(':')
            if (colon < 0) return null
            val v4 = parseIpLiteral(text.substring(colon + 1)) ?: return null
            val hi = ((v4[0].toInt() and 0xFF) shl 8) or (v4[1].toInt() and 0xFF)
            val lo = ((v4[2].toInt() and 0xFF) shl 8) or (v4[3].toInt() and 0xFF)
            text = text.substring(0, colon + 1) + hi.toString(16) + ":" + lo.toString(16)
        }
        val halves = text.split("::")
        if (halves.size > 2) return null
        fun groups(part: String): List<Int>? =
            if (part.isEmpty()) emptyList()
            else part.split(':').map { g ->
                if (g.isEmpty() || g.length > 4) return null
                g.toIntOrNull(16)?.takeIf { it in 0..0xFFFF } ?: return null
            }
        val left = groups(halves[0]) ?: return null
        val right = if (halves.size == 2) groups(halves[1]) ?: return null else emptyList()
        val all: List<Int> = if (halves.size == 2) {
            if (left.size + right.size > 7) return null
            left + List(8 - left.size - right.size) { 0 } + right
        } else {
            if (left.size != 8) return null
            left
        }
        val out = ByteArray(16)
        all.forEachIndexed { i, g ->
            out[i * 2] = (g shr 8).toByte()
            out[i * 2 + 1] = g.toByte()
        }
        return out
    }

    private fun isNonPublic(ip: ByteArray): Boolean {
        if (ip.size == 16) {
            // IPv4-mapped / compatible: judge by the embedded IPv4.
            val mapped = (0 until 10).all { ip[it].toInt() == 0 } &&
                ip[10].toInt() == -1 && ip[11].toInt() == -1
            val compatible = (0 until 12).all { ip[it].toInt() == 0 }
            if (mapped || compatible) return isNonPublic(ip.copyOfRange(12, 16))
            val b0 = ip[0].toInt() and 0xFF
            val b1 = ip[1].toInt() and 0xFF
            return when {
                ip.all { it.toInt() == 0 } -> true // ::
                b0 == 0xFE && (b1 and 0xC0) == 0x80 -> true // fe80::/10 link-local
                (b0 and 0xFE) == 0xFC -> true // fc00::/7 unique-local
                b0 == 0xFF -> true // multicast
                b0 == 0x20 && b1 == 0x01 && (ip[2].toInt() and 0xFF) == 0x0D &&
                    (ip[3].toInt() and 0xFF) == 0xB8 -> true // documentation
                else -> false
            }
        }
        val a = ip[0].toInt() and 0xFF
        val b = ip[1].toInt() and 0xFF
        val c = ip[2].toInt() and 0xFF
        return when {
            a == 0 -> true // 0.0.0.0/8 "this host"
            a == 10 -> true // private
            a == 127 -> true // loopback
            a == 169 && b == 254 -> true // link-local
            a == 172 && b in 16..31 -> true // private
            a == 192 && b == 168 -> true // private
            a == 100 && b in 64..127 -> true // CGNAT shared space
            a == 192 && b == 0 && (c == 0 || c == 2) -> true // 192.0.0.0/24 + TEST-NET-1
            a == 198 && (b in 18..19 || (b == 51 && c == 100)) -> true // benchmarking + TEST-NET-2
            a == 203 && b == 0 && c == 113 -> true // TEST-NET-3
            a >= 224 -> true // multicast + reserved + broadcast
            else -> false
        }
    }
}

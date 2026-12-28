package dev.cluvex.zedsecure.domain.config

/**
 * Adult-content block: ABSOLUTE and always on. There is deliberately no
 * setting, toggle, ruleset switch or profile field that can disable it —
 * every config builder in this app injects it unconditionally, ahead of
 * user rules, per-app lanes, direct/bypass rules and raw-JSON routing,
 * and forces DNS to Cloudflare for Families (malware + adult) DoH.
 *
 * Layers (fail-closed — each works without the others):
 *  1. `geosite:category-porn` when the downloaded geo files carry it.
 *  2. Keyword / token-regex domain rules (below), always emitted, so a
 *     missing or stale geosite.dat never opens the block.
 *  3. Family DoH for every resolver the app controls, so even a domain
 *     no rule matches resolves to 0.0.0.0 / NXDOMAIN upstream.
 *
 * False-positive care: ambiguous words (sex, adult, cock, dick, anal…)
 * only match as a whole label/token — `essex`, `sussex`, `sextant`,
 * `peacock`, `cocktail`, `adultswim`, `analysis` do NOT match. Only
 * unambiguous substrings (porn, hentai, xxx, known tube-site names…)
 * are plain keywords.
 */
object AdultBlock {

    /** The Routing screen shows this as a locked, always-on entry:
     *  there is no setting behind it and no way to switch it off. */
    const val ALWAYS_ON = true

    /** Exact start/routing diagnostic line (phone-log proof). */
    const val ROUTING_LOG_LINE = "I/AdultBlock stage=routing always-on"

    fun logRouting() {
        dev.cluvex.zedsecure.core.LogBus.append(ROUTING_LOG_LINE)
    }

    /** Cloudflare for Families DoH (blocks malware + adult content).
     *  Hostname form is REQUIRED: the family endpoint's certificate
     *  carries no IP SANs, so the v9-v11 IP-literal URL
     *  (https://1.1.1.3/dns-query) failed every TLS handshake with
     *  x509 "no IP SANs" and DNS was dead on every engine. The
     *  hostname is never resolved through an unfiltered resolver:
     *  Xray pins it in dns.hosts to [FAMILY_DNS_IPS], sing-box dials
     *  the pinned IP with tls.server_name = [FAMILY_DOH_HOST]. The
     *  SNI is therefore visible on a direct dial (Serverless family
     *  freedom), but a valid cert beats a resolver that can never
     *  connect; through a proxy/detour the SNI rides the tunnel. */
    const val FAMILY_DOH = "https://family.cloudflare-dns.com/dns-query"
    const val FAMILY_DOH_HOST = "family.cloudflare-dns.com"

    /** Same family filter over plain DNS, for TUN `addDnsServer` slots
     *  that only accept IPs (OpenConnect TUN, VpnService.Builder). */
    val FAMILY_DNS_IPS = listOf("1.1.1.3", "1.0.0.3")

    /** Xray blackhole tag used in raw-JSON configs, where a user-supplied
     *  outbound already named "block" might not be a blackhole at all. */
    const val XRAY_BLOCK_TAG = "zed-adult-block"

    /** sing-box DNS server tags injected by SingBoxConfigs/PerAppFront. */
    const val SINGBOX_DNS_TAG = "zed-adult-family-dns"
    const val SINGBOX_DNS_BOOTSTRAP_TAG = "zed-adult-family-bootstrap"

    const val GEOSITE = "geosite:category-porn"

    /** Unambiguous substrings: safe as plain keyword matches. */
    val KEYWORDS = listOf(
        "porn", "hentai", "xxx",
        "xvideos", "xnxx", "xhamster", "redtube", "brazzers", "onlyfans",
        "chaturbate", "spankbang", "rule34", "livejasmin", "stripchat",
        "bongacams", "myfreecams", "camgirl",
        "sexcam", "sextube", "sexchat", "sexvideo", "sexshop",
        "adultfriend", "adultchat", "adultcam", "adultvideo", "adulttube",
        "adultdating", "adultsite",
    )

    /** Ambiguous words: whole-token match only (see class doc). */
    private val TOKEN_WORDS = listOf(
        "sex", "adult", "erotic", "erotica", "nsfw", "milf", "fetish",
        "bdsm", "nude", "naked", "boobs", "pussy", "cock", "dick", "fuck",
        "whore", "slut", "escort", "stripper", "playboy", "penthouse",
        "hustler", "cam4", "fap", "anal", "blowjob", "handjob", "cumshot",
        "creampie", "gangbang", "threesome", "orgy", "masturbation",
        "vibrator", "dildo", "kink", "kinky", "swinger", "cuckold",
        "domina", "dominatrix", "bondage", "softcore", "topless",
    )

    /**
     * Token regex shared by Xray (`regexp:` prefix) and sing-box
     * (`domain_regex`). Go RE2 syntax; also valid as a Kotlin Regex for
     * [matches]. The optional trailing `s` covers plurals (escorts,
     * nudes) without letting `dick` match `dickssportinggoods`.
     */
    val TOKEN_REGEX: String =
        "(?i)(^|[.\\-_])(" + TOKEN_WORDS.joinToString("|") + ")s?([.\\-_]|[0-9]|$)"

    private val tokenRegex = Regex(TOKEN_REGEX)

    /** Adult TLDs, as sing-box domain_suffix entries. */
    val DOMAIN_SUFFIXES = listOf(".xxx", ".adult", ".porn", ".sex")

    /**
     * Xray routing `domain` entries. [geositeAvailable] must only be true
     * when the geo files are present AND carry category-porn — emitting
     * a geosite code the core cannot load would stop the whole config.
     * Keyword/regex entries are always present (fail-closed).
     */
    fun xrayDomains(geositeAvailable: Boolean): List<String> = buildList {
        if (geositeAvailable) add(GEOSITE)
        KEYWORDS.forEach { add("keyword:$it") }
        add("regexp:$TOKEN_REGEX")
    }

    /** True when [host] matches the keyword/token layer. Used to strip
     *  user DNS-host pins that would resolve an adult name around the
     *  family resolver. Geosite membership cannot be checked here. */
    fun matches(host: String): Boolean {
        val h = host.trim().lowercase().removePrefix("domain:").removePrefix("full:")
        if (h.isEmpty()) return false
        if (KEYWORDS.any { it in h }) return true
        if (DOMAIN_SUFFIXES.any { h.endsWith(it) }) return true
        return tokenRegex.containsMatchIn(h)
    }
}

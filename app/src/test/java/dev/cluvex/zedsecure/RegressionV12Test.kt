package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.domain.config.AdultBlock
import dev.cluvex.zedsecure.domain.config.ConfigParser
import dev.cluvex.zedsecure.domain.config.DomainKillSwitch
import dev.cluvex.zedsecure.domain.config.LazyLanePolicy
import dev.cluvex.zedsecure.domain.config.LocalProxyAuth
import dev.cluvex.zedsecure.domain.config.PerAppFront
import dev.cluvex.zedsecure.domain.config.PqTls
import dev.cluvex.zedsecure.domain.config.SingBoxConfigs
import dev.cluvex.zedsecure.domain.config.XrayJsonBuilder
import dev.cluvex.zedsecure.domain.model.AppSettings
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v12: DoH hostname/cert fix, engine main + per-app lanes, lazy lane
 * engines, domain/IP kill switch, opt-in PQ TLS. Zero-regression
 * anchors: PQ off and kill list empty leave configs unchanged.
 */
class RegressionV12Test {

    private fun parse(json: String): JsonObject =
        Json.parseToJsonElement(json).jsonObject

    // ---- 1. DNS -------------------------------------------------

    @Test
    fun cloudflareDohIsHostnameWithHostsPinInXray() {
        assertEquals(
            "https://cloudflare-dns.com/dns-query",
            AdultBlock.CLOUDFLARE_DOH,
        )
        val front = XrayJsonBuilder.buildEngineFront(
            XrayJsonBuilder.EngineFront(port = 10900),
        )
        assertFalse(front.contains("https://1.1.1.1/dns-query"))
        val root = parse(front)
        val dns = root["dns"]!!.jsonObject
        val hosts = dns["hosts"]!!.jsonObject
        assertEquals(
            listOf("1.1.1.1", "1.0.0.1"),
            hosts[AdultBlock.CLOUDFLARE_DOH_HOST]!!.jsonArray
                .map { it.jsonPrimitive.content },
        )
        val servers = dns["servers"]!!.jsonArray
        assertTrue(servers.any {
            it.jsonPrimitive.contentOrNull == AdultBlock.CLOUDFLARE_DOH
        })
    }

    @Test
    fun cloudflareDohSingBoxPinnedIpWithServerName() {
        val servers = SingBoxConfigs.cloudflareDnsServers(detour = "app-default")
        val dohServer = servers.first {
            it["tag"]?.jsonPrimitive?.contentOrNull == AdultBlock.SINGBOX_DNS_TAG
        }
        assertEquals("https", dohServer["type"]!!.jsonPrimitive.content)
        assertEquals("1.1.1.1", dohServer["server"]!!.jsonPrimitive.content)
        assertEquals(
            AdultBlock.CLOUDFLARE_DOH_HOST,
            dohServer["tls"]!!.jsonObject["server_name"]!!.jsonPrimitive.content,
        )
        assertEquals("app-default", dohServer["detour"]!!.jsonPrimitive.content)
        // v22: the per-app front does NOT carry the DoH resolver
        // any more (EOF 1.1.1.1:443 through Serverless main/lane);
        // its own resolution is plain UDP DNS via the default
        // lane. cloudflareDnsServers itself (sing-box mains)
        // is unchanged, asserted above.
        val frontJson = PerAppFront.build(
            PerAppFront.lanes(mapOf("com.example.app" to "p1")),
            defaultXrayPort = 10808,
            auth = null,
        )
        assertFalse(frontJson.contains(AdultBlock.CLOUDFLARE_DOH_HOST))
        assertFalse(frontJson.contains("hijack-dns"))
        val front = parse(frontJson)
        val dnsServers = front["dns"]!!.jsonObject["servers"]!!.jsonArray
            .map { it.jsonObject }
        assertTrue(dnsServers.any {
            it["type"]?.jsonPrimitive?.contentOrNull == "udp" &&
                it["server"]?.jsonPrimitive?.contentOrNull == "1.1.1.1" &&
                it["detour"]?.jsonPrimitive?.contentOrNull == PerAppFront.DEFAULT_TAG
        })
    }

    @Test
    fun serverlessRawDnsNoForcedResolverInjected() {
        // Superseded by v14: Serverless keeps its own DNS exactly
        // upstream; with no dns block only the module tag is added,
        // no Cloudflare resolver is injected (that killed DNS EOF).
        val raw = """
        {"inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":10808}],
         "outbounds":[
           {"tag":"proxy","protocol":"freedom","settings":{"domainStrategy":"AsIs"}},
           {"tag":"block","protocol":"blackhole"}],
         "routing":{"rules":[{"type":"field","port":"443","outboundTag":"proxy"}]}}
        """.trimIndent()
        val out = XrayJsonBuilder.normalizeRawJson(raw)
        assertFalse(out.contains(AdultBlock.CLOUDFLARE_DOH))
        val root = parse(out)
        val dns = root["dns"]!!.jsonObject
        assertEquals("dns-module", dns["tag"]!!.jsonPrimitive.content)
        assertFalse(dns.containsKey("servers"))
        assertFalse(dns.containsKey("hosts"))
    }

    // ---- 2. Engine main + lanes --------------------------------

    @Test
    fun plannerMainKindMatrix() {
        val supported = listOf(
            "xray", "aether", "firefox", "lantern", "geph", "psiphon",
            "tor", "ssh", "dns_tunnel", "apps_script", "sing_box",
            "cross_chain", "master_dns", "sni_spoof", "ws_tunnel",
            "rakhsh",
        )
        supported.forEach {
            assertTrue(it, PerAppFront.supportsMainKind(it))
        }
        // System-VPN-only mains: clear refusal, never fake lanes.
        assertFalse(PerAppFront.supportsMainKind("openconnect"))
        assertFalse(PerAppFront.supportsMainKind("ikev2"))
    }

    @Test
    fun engineFrontCarriesLaneInboundsAndDefault() {
        // Scenario: main=MASQUE (engine front), YouTube->Serverless
        // lane (custom), Instagram->MASQUE lane (engine socks),
        // Muse->VLESS lane (link). The front config is the default
        // inbound the sing-box TUN front dials.
        val lanes = PerAppFront.lanes(
            mapOf(
                "com.google.android.youtube" to "serverless",
                "com.instagram.android" to "masque2",
                "com.anthropic.claude" to "vless1",
            ),
        )
        assertEquals(3, lanes.size)
        val vless = ConfigParser.parse(
            "vless://11111111-1111-1111-1111-111111111111@example.com:443" +
                "?security=tls&sni=example.com&type=ws&path=%2Fws#claude",
        )
        val front = XrayJsonBuilder.buildEngineFront(
            XrayJsonBuilder.EngineFront(port = 10910, udp = true),
            options = XrayJsonBuilder.BuildOptions(
                appInbounds = lanes.map {
                    XrayJsonBuilder.AppInbound(
                        it.inboundTag, it.xrayPort, "profile:${it.profileId}",
                    )
                },
                ruleOutbounds = mapOf("profile:vless1" to vless),
                laneSocksOutbounds = mapOf(
                    "profile:masque2" to XrayJsonBuilder.LaneSocks(
                        lanes.first { it.profileId == "masque2" }.enginePort,
                    ),
                ),
                customRuleOutbounds = mapOf(
                    "profile:serverless" to """
                    {"outbounds":[{"tag":"proxy","protocol":"freedom",
                      "settings":{"domainStrategy":"AsIs"}}]}
                    """.trimIndent(),
                ),
            ),
        )
        val root = parse(front)
        val inboundTags = root["inbounds"]!!.jsonArray
            .map { it.jsonObject["tag"]!!.jsonPrimitive.content }
        lanes.forEach { assertTrue(it.inboundTag in inboundTags) }
        val outbounds = root["outbounds"]!!.jsonArray.map { it.jsonObject }
        // Default egress = main engine SOCKS.
        val proxy = outbounds.first {
            it["tag"]?.jsonPrimitive?.contentOrNull == "proxy"
        }
        assertEquals(
            10910,
            proxy["settings"]!!.jsonObject["port"]!!.jsonPrimitive.content.toInt(),
        )
        // Adult rule still first.
        val rules = root["routing"]!!.jsonObject["rules"]!!.jsonArray
            .map { it.jsonObject }
        assertEquals("block", rules[0]["outboundTag"]!!.jsonPrimitive.content)
        // Sing-box front: package rules per lane, final = default.
        val singFront = parse(
            PerAppFront.build(lanes, defaultXrayPort = 10808, auth = null),
        )
        val route = singFront["route"]!!.jsonObject
        assertEquals(
            PerAppFront.DEFAULT_TAG,
            route["final"]!!.jsonPrimitive.content,
        )
        val routeRules = route["rules"]!!.jsonArray.map { it.jsonObject }
        lanes.forEach { lane ->
            assertTrue(routeRules.any {
                it["outbound"]?.jsonPrimitive?.contentOrNull == lane.outboundTag &&
                    (it["package_name"] as? JsonArray)
                        ?.map { p -> p.jsonPrimitive.content } == lane.packages
            })
        }
    }

    @Test
    fun singBoxMainMergeLanesIdempotent() {
        val main = """
        {"inbounds":[{"type":"tun","tag":"tun-in"},
                     {"type":"mixed","tag":"zed-local","listen":"127.0.0.1","listen_port":10808}],
         "outbounds":[{"type":"direct","tag":"direct"}],
         "route":{"rules":[{"action":"sniff"}],"final":"direct"}}
        """.trimIndent()
        val lanes = PerAppFront.lanes(mapOf("com.example.app" to "p1"))
        val once = PerAppFront.mergeIntoSingBoxMain(
            main, lanes, auth = LocalProxyAuth.Credentials("u", "p"),
        )
        val twice = PerAppFront.mergeIntoSingBoxMain(
            once, lanes, auth = LocalProxyAuth.Credentials("u", "p"),
        )
        val root = parse(twice)
        val laneOutbounds = root["outbounds"]!!.jsonArray.map { it.jsonObject }
            .filter { it["tag"]?.jsonPrimitive?.contentOrNull == lanes[0].outboundTag }
        assertEquals(1, laneOutbounds.size)
        assertEquals(
            lanes[0].xrayPort,
            laneOutbounds[0]["server_port"]!!.jsonPrimitive.content.toInt(),
        )
        val laneRules = root["route"]!!.jsonObject["rules"]!!.jsonArray
            .map { it.jsonObject }
            .filter { it["outbound"]?.jsonPrimitive?.contentOrNull == lanes[0].outboundTag }
        assertEquals(1, laneRules.size)
    }

    // ---- 3. Lazy lanes ------------------------------------------

    @Test
    fun lazyDefaultOnAndPolicy() {
        assertTrue(AppSettings().perAppLazyLaneEngines)
        assertTrue(LazyLanePolicy.DEFAULT_ENABLED)
        assertEquals(
            LazyLanePolicy.LaneState.Waiting,
            LazyLanePolicy.initialState(lazyEnabled = true, isEngineLane = true),
        )
        // Link lanes are never lazy.
        assertEquals(
            LazyLanePolicy.LaneState.Eager,
            LazyLanePolicy.initialState(lazyEnabled = true, isEngineLane = false),
        )
        assertEquals(
            LazyLanePolicy.LaneState.Eager,
            LazyLanePolicy.initialState(lazyEnabled = false, isEngineLane = true),
        )
        assertTrue(LazyLanePolicy.shouldStart(LazyLanePolicy.LaneState.Waiting))
        assertTrue(LazyLanePolicy.shouldStart(LazyLanePolicy.LaneState.Stopped))
        assertFalse(LazyLanePolicy.shouldStart(LazyLanePolicy.LaneState.Running))
        assertFalse(LazyLanePolicy.shouldStart(LazyLanePolicy.LaneState.Starting))
        val now = 1_000_000L
        assertTrue(
            LazyLanePolicy.shouldStop(
                LazyLanePolicy.LaneState.Running,
                now - LazyLanePolicy.IDLE_MS, now, foreground = false,
            ),
        )
        assertFalse(
            LazyLanePolicy.shouldStop(
                LazyLanePolicy.LaneState.Running,
                now - LazyLanePolicy.IDLE_MS, now, foreground = true,
            ),
        )
        assertFalse(
            LazyLanePolicy.shouldStop(
                LazyLanePolicy.LaneState.Running,
                now - 1_000, now, foreground = false,
            ),
        )
        val lane = PerAppFront.lanes(mapOf("com.example.app" to "p1"))[0]
        assertTrue(
            LazyLanePolicy.matchesConnection(lane, "com.example.app", "whatever"),
        )
        assertTrue(
            LazyLanePolicy.matchesConnection(lane, "", lane.outboundTag),
        )
        assertFalse(
            LazyLanePolicy.matchesConnection(lane, "com.other.app", "app-default"),
        )
        // v20: MAQUE typo in stored profile names displays as MASQUE.
        assertEquals("MASQUE TCP", LazyLanePolicy.fixMasqueTypo("MAQUE TCP"))
        assertEquals("Masque tcp", LazyLanePolicy.fixMasqueTypo("Maque tcp"))
        assertEquals("masque", LazyLanePolicy.fixMasqueTypo("maque"))
        assertEquals("MASQUE", LazyLanePolicy.fixMasqueTypo("MASQUE"))
        assertEquals("MAQUETTE", LazyLanePolicy.fixMasqueTypo("MAQUETTE"))
        // v20: waiting reason + starting timeout (no eternal states).
        assertEquals(
            LazyLanePolicy.LaneReason.AppNotOpened,
            LazyLanePolicy.waitingReason(usageAccessGranted = true),
        )
        assertEquals(
            LazyLanePolicy.LaneReason.NoUsageAccess,
            LazyLanePolicy.waitingReason(usageAccessGranted = false),
        )
        assertFalse(
            LazyLanePolicy.startTimedOut(
                LazyLanePolicy.LaneState.Starting, now, now + LazyLanePolicy.START_TIMEOUT_MS - 1,
            ),
        )
        assertTrue(
            LazyLanePolicy.startTimedOut(
                LazyLanePolicy.LaneState.Starting, now, now + LazyLanePolicy.START_TIMEOUT_MS,
            ),
        )
        assertFalse(
            LazyLanePolicy.startTimedOut(
                LazyLanePolicy.LaneState.Waiting, now, now + LazyLanePolicy.START_TIMEOUT_MS,
            ),
        )
        // Failed (incl. timeout) is retryable by trigger/manual start.
        assertTrue(LazyLanePolicy.shouldStart(LazyLanePolicy.LaneState.Failed))
    }

    // ---- A. Domain/IP kill switch -------------------------------

    @Test
    fun killSwitchNormalize() {
        val lists = DomainKillSwitch.listsOf(
            listOf("https://*.Example.COM:443/path", "bad_domain", "ok.org", "1.2.3.4"),
            listOf("203.0.113.7", "198.51.100.0/24", "999.1.1.1", "2001:db8::1"),
        )
        assertEquals(listOf("example.com", "ok.org"), lists.domains)
        assertEquals(
            listOf("198.51.100.0/24", "2001:db8::1", "203.0.113.7"),
            lists.ips,
        )
        assertNull(DomainKillSwitch.normalizeDomain("localhost"))
        assertNull(DomainKillSwitch.normalizeIp("example.com"))
    }

    @Test
    fun killSwitchMergeXrayAfterAdultIdempotent() {
        val lists = DomainKillSwitch.listsOf(
            listOf("blocked.example"), listOf("203.0.113.7"),
        )
        val front = XrayJsonBuilder.buildEngineFront(
            XrayJsonBuilder.EngineFront(port = 10900),
            options = XrayJsonBuilder.BuildOptions(
                killSwitchDomains = lists.domains,
                killSwitchIps = lists.ips,
            ),
        )
        val root = parse(front)
        val rules = root["routing"]!!.jsonObject["rules"]!!.jsonArray
            .map { it.jsonObject }
        assertEquals("block", rules[0]["outboundTag"]!!.jsonPrimitive.content)
        assertEquals(
            DomainKillSwitch.XRAY_BLOCK_TAG,
            rules[1]["outboundTag"]!!.jsonPrimitive.content,
        )
        assertTrue(
            rules[1]["domain"]!!.jsonArray
                .any { it.jsonPrimitive.content == "domain:blocked.example" },
        )
        // Raw merge is idempotent and empty list is a no-op.
        val merged = DomainKillSwitch.mergeIntoXray(front, lists)
        val mergedTwice = DomainKillSwitch.mergeIntoXray(merged, lists)
        val killRules = parse(mergedTwice)["routing"]!!.jsonObject["rules"]!!
            .jsonArray.map { it.jsonObject }
            .filter {
                it["outboundTag"]?.jsonPrimitive?.contentOrNull ==
                    DomainKillSwitch.XRAY_BLOCK_TAG
            }
        assertEquals(1, killRules.size)
        assertEquals(front, DomainKillSwitch.mergeIntoXray(front, DomainKillSwitch.Lists()))
    }

    @Test
    fun killSwitchBlocklistOnlyConfig() {
        val lists = DomainKillSwitch.listsOf(
            listOf("blocked.example"), listOf("203.0.113.0/24"),
        )
        val root = parse(DomainKillSwitch.blocklistOnlyConfig(lists))
        val route = root["route"]!!.jsonObject
        assertEquals("direct", route["final"]!!.jsonPrimitive.content)
        val rules = route["rules"]!!.jsonArray.map { it.jsonObject }
        assertTrue(rules.any { it["action"]?.jsonPrimitive?.contentOrNull == "hijack-dns" })
        assertTrue(rules.any {
            (it["domain_suffix"] as? JsonArray)
                ?.any { d -> d.jsonPrimitive.content == "blocked.example" } == true &&
                it["action"]?.jsonPrimitive?.contentOrNull == "reject"
        })
        assertTrue(rules.any {
            (it["ip_cidr"] as? JsonArray)
                ?.any { d -> d.jsonPrimitive.content == "203.0.113.0/24" } == true
        })
        // Cloudflare DoH with server_name, direct detour.
        val dnsServers = root["dns"]!!.jsonObject["servers"]!!.jsonArray
            .map { it.jsonObject }
        assertTrue(dnsServers.any {
            it["tls"]?.jsonObject?.get("server_name")
                ?.jsonPrimitive?.contentOrNull == AdultBlock.CLOUDFLARE_DOH_HOST
        })
        // Merge into sing-box front is idempotent.
        val front = PerAppFront.build(emptyList(), defaultXrayPort = 10808, auth = null)
        val merged = DomainKillSwitch.mergeIntoSingBox(
            DomainKillSwitch.mergeIntoSingBox(front, lists), lists,
        )
        val killRules = parse(merged)["route"]!!.jsonObject["rules"]!!.jsonArray
            .map { it.jsonObject }
            .filter { it.containsKey("domain_suffix") }
        assertEquals(1, killRules.size)
    }

    // ---- B. PQ TLS ----------------------------------------------

    private fun tlsServer() = ConfigParser.parse(
        "vless://11111111-1111-1111-1111-111111111111@example.com:443" +
            "?security=tls&sni=example.com&type=tcp#pq",
    )

    @Test
    fun pqOffLegacyConfigUnchanged() {
        assertFalse(AppSettings().pqTlsPreference)
        val legacy = XrayJsonBuilder.build(tlsServer())
        val explicitOff = XrayJsonBuilder.build(
            tlsServer(),
            options = XrayJsonBuilder.BuildOptions(pqTlsPreference = false),
        )
        assertEquals(legacy, explicitOff)
        assertFalse(legacy.contains("X25519MLKEM768"))
        assertFalse(legacy.contains("curvePreferences"))
        // No insecure fallback is ever added.
        assertFalse(legacy.contains("allowInsecure"))
        assertNull(PqTls.curvePreferences(null, pqEnabled = false))
        assertEquals(
            listOf("X25519"),
            PqTls.curvePreferences("X25519", pqEnabled = false),
        )
    }

    @Test
    fun pqOnPrefersMlkemWithClassicalFallback() {
        val out = XrayJsonBuilder.build(
            tlsServer(),
            options = XrayJsonBuilder.BuildOptions(pqTlsPreference = true),
        )
        val root = parse(out)
        val proxy = root["outbounds"]!!.jsonArray.map { it.jsonObject }
            .first { it["tag"]?.jsonPrimitive?.contentOrNull == "proxy" }
        val curves = proxy["streamSettings"]!!.jsonObject["tlsSettings"]!!
            .jsonObject["curvePreferences"]!!.jsonArray
            .map { it.jsonPrimitive.content }
        assertEquals(
            listOf("X25519MLKEM768", "X25519", "P-256", "P-384"),
            curves,
        )
        assertFalse(out.contains("allowInsecure"))
        // Profile's own curves are kept after ML-KEM.
        assertEquals(
            listOf("X25519MLKEM768", "P-521"),
            PqTls.curvePreferences("P-521", pqEnabled = true),
        )
    }

    @Test
    fun vlessMlkemEncryptionPreservedNotInvented() {
        assertTrue(PqTls.isMlkemEncryption("mlkem768x25519plus.native.0rtt.key"))
        assertFalse(PqTls.isMlkemEncryption("none"))
        // A plain profile never gains ML-KEM encryption from PQ on.
        val out = XrayJsonBuilder.build(
            tlsServer(),
            options = XrayJsonBuilder.BuildOptions(pqTlsPreference = true),
        )
        assertFalse(out.lowercase().contains("mlkem768x25519plus"))
    }
}

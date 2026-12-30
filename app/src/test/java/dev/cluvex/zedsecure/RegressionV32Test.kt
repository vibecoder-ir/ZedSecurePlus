package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.domain.config.CustomConfig
import dev.cluvex.zedsecure.domain.config.NetMergeConfig
import dev.cluvex.zedsecure.domain.config.PerAppFront
import dev.cluvex.zedsecure.domain.config.XrayJsonBuilder
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v32 (A54 v31 log): pure Serverless lane DoH to 1.1.1.1:443
 * (SNI cloudflare-dns.com) through the lane dialer died EOF on
 * every exchange — no poisoned answer, the DoH dial itself was
 * killed. Serverless-as-main never dials that pair: its
 * dns-module DoH (h2c+one://cloudflare-dns.com) is routed to
 * tls-repack-dns, whose finalmask fragments the ClientHello
 * and whose settings.redirect + dns.hosts pin the dial to a
 * clean Cloudflare IPv4. The lane lifted only the TLS dialer
 * (merge-only) and discarded dns/routing/repack entirely.
 *
 * v32 replicates the main-mode chain in the lane: front DoH
 * server = repack redirect IP with the resolver SNI, and a
 * cloned repack outbound beside the lane claims only that
 * dial (lane inbound -> redirect IP:443), ahead of the generic
 * lane rule. One variable: lane DNS mechanism. NetMerge v31
 * direct steering, MITM/normal lanes, adult-first and QUIC
 * reject unchanged.
 */
class RegressionV32Test {

    private fun parse(json: String): JsonObject =
        Json.parseToJsonElement(json).jsonObject

    // Patterniha-shaped pure Serverless fixture (no secrets):
    // dns-module DoH -> tls-repack-dns (fragment + redirect),
    // TLS dialer tcp-oob-try (merge only).
    private val serverlessRaw = """
        {"remarks":"Serverless fixture",
         "inbounds":[{"tag":"mixed-in","protocol":"mixed","listen":"127.0.0.1","port":10808,
                      "settings":{"auth":"noauth","udp":true},
                      "sniffing":{"enabled":true,"destOverride":["fakedns","tls"],"routeOnly":true}}],
         "dns":{"hosts":{"dns.redirect":["2606:4700:4408::ac40:9bd1","188.114.99.0"]},
                "servers":[
                  {"address":"fakedns","domains":["geosite:youtube","domain:googlevideo.com"]},
                  {"tag":"no-filter-dns","address":"h2c+one://cloudflare-dns.com/dns-query","finalQuery":true},
                  {"tag":"domestic-dns","address":"localhost","domains":["domain:ir"]}],
                "queryStrategy":"UseSystem"},
         "outbounds":[
           {"tag":"block","protocol":"blackhole"},
           {"tag":"tcp-direct","protocol":"direct",
            "streamSettings":{"finalmask":{"tcp":[{"type":"merge","settings":{"times":100}}]}}},
           {"tag":"udp-direct","protocol":"direct"},
           {"tag":"dns-out","protocol":"dns","settings":{"userLevel":12}},
           {"tag":"tcp-oob-try","protocol":"direct",
            "streamSettings":{"finalmask":{"tcp":[{"type":"merge","settings":{"times":100}}]}}},
           {"tag":"tls-repack-dns","protocol":"direct",
            "settings":{"redirect":"dns.redirect:0"},
            "streamSettings":{"finalmask":{"tcp":[
              {"type":"merge","settings":{"times":100}},
              {"type":"fragment","settings":{"packets":"1-1","lengths":["43"],"maxSplit":"2"}}]}}}],
         "routing":{"domainStrategy":"AsIs","rules":[
           {"type":"field","inboundTag":["no-filter-dns"],"outboundTag":"tls-repack-dns"},
           {"type":"field","port":"53","outboundTag":"dns-out"},
           {"type":"field","network":"tcp","protocol":["tls"],"ip":["0.0.0.0/0","::/0"],"outboundTag":"tcp-oob-try"},
           {"type":"field","network":"tcp","ip":["0.0.0.0/0","::/0"],"outboundTag":"tcp-direct"}]}}
    """.trimIndent()

    private fun rulesOf(root: JsonObject): List<JsonObject> =
        root["routing"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }

    private fun outboundsOf(root: JsonObject): List<JsonObject> =
        root["outbounds"]!!.jsonArray.map { it.jsonObject }

    private fun inboundTags(rule: JsonObject): List<String> =
        (rule["inboundTag"] as? JsonArray)
            ?.mapNotNull { it.jsonPrimitive.contentOrNull }.orEmpty()

    @Test fun repackChainExtractedNotWellKnownIp() {
        val repack = CustomConfig.serverlessDnsRepack(serverlessRaw)
        assertEquals("cloudflare-dns.com", repack!!.host)
        assertEquals("188.114.99.0", repack.ip)
        assertEquals("tls-repack-dns", repack.outboundTag)
        // The lane dial IP is the redirect IP, never 1.1.1.1.
        assertEquals(
            "cloudflare-dns.com" to "188.114.99.0",
            CustomConfig.dohResolver(serverlessRaw),
        )
    }

    @Test fun frontDohServerIsRedirectIpWithResolverSni() {
        val lanes = PerAppFront.lanes(
            mapOf(
                "com.google.android.youtube" to "yt",
                "com.example.mitm" to "mitm",
                "com.example.plain" to "p1",
            ),
            serverlessProfileIds = setOf("yt", "mitm"),
            rawInjectedProfileIds = setOf("yt", "mitm"),
            pureServerlessProfileIds = setOf("yt"),
            dohByProfileId = mapOf(
                "yt" to CustomConfig.dohResolver(serverlessRaw)!!,
            ),
        )
        val front = parse(
            PerAppFront.build(lanes, defaultXrayPort = 10808, auth = null),
        )
        val servers = front["dns"]!!.jsonObject["servers"]!!.jsonArray
            .map { it.jsonObject }
        fun laneDns(id: String) = servers.first {
            it["tag"]?.jsonPrimitive?.contentOrNull ==
                if (id == "yt") PerAppFront.FAKEIP_DNS_TAG
                else PerAppFront.laneDnsTag(id)
        }
        val yt = laneDns("yt")
        // v33: FakeIP front, no DNS dial (v32 DoH EOF'd slow).
        assertEquals("fakeip", yt["type"]!!.jsonPrimitive.content)
        assertEquals("198.18.0.0/15", yt["inet4_range"]!!.jsonPrimitive.content)
        // No plain lane DNS and no 1.1.1.1 DoH pin for the lane.
        assertFalse(servers.any {
            it["tag"]?.jsonPrimitive?.contentOrNull ==
                PerAppFront.laneDnsTag("yt") &&
                it["server"]?.jsonPrimitive?.contentOrNull == "1.1.1.1"
        })
        // MITM tcp / plain udp unchanged; QUIC reject for the
        // serverless lane packages still ahead of lane rules.
        assertEquals("tcp", laneDns("mitm")["type"]!!.jsonPrimitive.content)
        assertEquals("udp", laneDns("p1")["type"]!!.jsonPrimitive.content)
        val routeRules = front["route"]!!.jsonObject["rules"]!!.jsonArray
            .map { it.jsonObject }
        assertTrue(routeRules.any {
            it["action"]?.jsonPrimitive?.contentOrNull == "reject" &&
                it["network"]?.jsonPrimitive?.contentOrNull == "udp" &&
                it["port"]?.jsonPrimitive?.contentOrNull == "443"
        })
    }

    @Test fun engineFrontClonesRepackOutboundAndRule() {
        val out = XrayJsonBuilder.buildEngineFront(
            XrayJsonBuilder.EngineFront(port = 10900),
            options = XrayJsonBuilder.BuildOptions(
                appInbounds = listOf(
                    XrayJsonBuilder.AppInbound("app-in-yt", 24101, "profile:yt"),
                ),
                customRuleOutbounds = mapOf("profile:yt" to serverlessRaw),
            ),
        )
        val root = parse(out)
        val outbounds = outboundsOf(root)
        // Lane dialer + cloned repack outbound beside it.
        val dialer = outbounds.first {
            it["tag"]?.jsonPrimitive?.contentOrNull == "out-profile_yt"
        }
        assertEquals("direct", dialer["protocol"]!!.jsonPrimitive.content)
        val repack = outbounds.first {
            it["tag"]?.jsonPrimitive?.contentOrNull == "out-profile_yt-dns"
        }
        assertEquals("direct", repack["protocol"]!!.jsonPrimitive.content)
        assertEquals(
            "188.114.99.0:0",
            repack["settings"]!!.jsonObject["redirect"]!!
                .jsonPrimitive.content,
        )
        // Fragment finalmask survives the clone.
        val mask = repack["streamSettings"]!!.jsonObject["finalmask"]!!
            .jsonObject["tcp"]!!.jsonArray.map { it.jsonObject }
        assertTrue(mask.any {
            it["type"]?.jsonPrimitive?.contentOrNull == "fragment"
        })
        // Rule: lane inbound + redirect IP:443 -> repack clone,
        // ahead of the generic lane rule; adult block still first.
        val rules = rulesOf(root)
        assertEquals(
            "block",
            rules.first()["outboundTag"]!!.jsonPrimitive.content,
        )
        // v33: dns-module server tag -> repack clone.
        val repackRuleIdx = rules.indexOfFirst {
            "out-profile_yt-dnsmod" in inboundTags(it) &&
                it["outboundTag"]?.jsonPrimitive?.contentOrNull ==
                "out-profile_yt-dns"
        }
        val genericIdx = rules.indexOfFirst {
            "app-in-yt" in inboundTags(it) &&
                it["outboundTag"]?.jsonPrimitive?.contentOrNull ==
                "out-profile_yt" && it["port"] == null
        }
        assertTrue(repackRuleIdx >= 0 && genericIdx > repackRuleIdx)
        // Cloned dns-module server present with fakedns domains.
        val dnsServers = root["dns"]!!.jsonObject["servers"]!!.jsonArray
            .mapNotNull { (it as? JsonObject) }
        val dnsmod = dnsServers.first {
            it["tag"]?.jsonPrimitive?.contentOrNull == "out-profile_yt-dnsmod"
        }
        assertEquals(
            "h2c+one://cloudflare-dns.com/dns-query",
            dnsmod["address"]!!.jsonPrimitive.content,
        )
        assertTrue(dnsmod["domains"]!!.jsonArray
            .map { it.jsonPrimitive.content }.contains("geosite:youtube"))
        // No port-53 hijack into the shared dns-module for the lane.
        assertFalse(rules.any {
            "app-in-yt" in inboundTags(it) &&
                it["port"]?.jsonPrimitive?.contentOrNull == "53"
        })
    }

    @Test fun rawMainClonesRepackOutboundAndRule() {
        val out = XrayJsonBuilder.normalizeRawJson(
            serverlessRaw,
            options = XrayJsonBuilder.BuildOptions(
                appInbounds = listOf(
                    XrayJsonBuilder.AppInbound("app-in-yt", 24101, "profile:yt"),
                ),
                customRuleOutbounds = mapOf("profile:yt" to serverlessRaw),
            ),
        )
        val root = parse(out)
        assertTrue(outboundsOf(root).any {
            it["tag"]?.jsonPrimitive?.contentOrNull == "out-profile_yt-dns"
        })
        val rules = rulesOf(root)
        assertEquals(
            "zed-adult-block",
            rules.first()["outboundTag"]!!.jsonPrimitive.content,
        )
        val repackRuleIdx = rules.indexOfFirst {
            "out-profile_yt-dnsmod" in inboundTags(it) &&
                it["outboundTag"]?.jsonPrimitive?.contentOrNull ==
                "out-profile_yt-dns"
        }
        val genericIdx = rules.indexOfFirst {
            "app-in-yt" in inboundTags(it) &&
                it["outboundTag"]?.jsonPrimitive?.contentOrNull ==
                "out-profile_yt" && it["port"] == null
        }
        assertTrue(repackRuleIdx >= 0 && genericIdx > repackRuleIdx)
    }

    @Test fun noRepackChainKeepsV31Fallback() {
        val plain = """
            {"dns":{"servers":["https://dns.google/dns-query"]},
             "outbounds":[{"tag":"direct","protocol":"freedom"}],
             "routing":{"rules":[]}}
        """.trimIndent()
        assertEquals(null, CustomConfig.serverlessDnsRepack(plain))
        assertEquals("dns.google" to "8.8.8.8", CustomConfig.dohResolver(plain))
    }

    @Test fun netMergeV31DirectSteeringIntact() {
        val xray = """
            {"outbounds":[
              {"tag":"proxy","protocol":"vless",
               "settings":{"address":"example.com","port":443}},
              {"tag":"direct","protocol":"freedom","settings":{}},
              {"tag":"block","protocol":"blackhole","settings":{}}],
             "routing":{"rules":[
               {"type":"field","domain":["geosite:category-porn"],"outboundTag":"block"},
               {"type":"field","ip":["geoip:private"],"outboundTag":"direct"},
               {"type":"field","domain":["geosite:ir"],"outboundTag":"direct"}]}}
        """.trimIndent()
        assertEquals(xray, NetMergeConfig.applyXray(xray, 0).json)
        val result = NetMergeConfig.applyXray(xray, 18080)
        assertTrue(result.wired)
        assertTrue(result.applied.contains(NetMergeConfig.DIRECT_TAG))
    }
}

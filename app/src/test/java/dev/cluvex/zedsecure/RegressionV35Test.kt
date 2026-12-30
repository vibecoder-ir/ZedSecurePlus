package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.domain.config.PerAppFront
import dev.cluvex.zedsecure.domain.config.SingBoxConfigs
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
 * v35 (A54 v34 log): FakeIP + domain into lane worked, but Xray
 * dns-module resolution failed rcode:2 for youtubei/ytimg.
 * assemble/forceCloudflareDns pin cloudflare-dns.com ->
 * 1.1.1.1/1.0.0.1 in dns.hosts, so the cloned h2c+one dial
 * targeted the exact well-known IP pair killed in v31. The
 * proven standalone config leaves the hostname unpinned and
 * tls-repack-dns redirects to the clean IP. With a serverless
 * lane present the pin must be the repack redirect IP, and
 * the cloned server keeps upstream timeoutMs. Both paths.
 */
class RegressionV35Test {

    private fun parse(json: String): JsonObject =
        Json.parseToJsonElement(json).jsonObject

    private val serverlessRaw = """
        {"remarks":"Serverless fixture",
         "inbounds":[{"tag":"mixed-in","protocol":"mixed","listen":"127.0.0.1","port":10808,
                      "settings":{"auth":"noauth","udp":true},
                      "sniffing":{"enabled":true,"destOverride":["fakedns","tls"],"routeOnly":true}}],
         "dns":{"hosts":{"dns.redirect":["2606:4700:4408::ac40:9bd1","188.114.99.0"]},
                "servers":[
                  {"address":"fakedns","domains":["geosite:youtube","domain:googlevideo.com"]},
                  {"tag":"no-filter-dns","address":"h2c+one://cloudflare-dns.com/dns-query","timeoutMs":12000,"finalQuery":true},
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

    private fun assertRepin(root: JsonObject) {
        val dns = root["dns"]!!.jsonObject
        val pin = dns["hosts"]!!.jsonObject["cloudflare-dns.com"]!!
            .jsonArray.map { it.jsonPrimitive.content }
        assertEquals(listOf("188.114.99.0"), pin)
        assertFalse("1.1.1.1" in pin)
        val dnsmod = dns["servers"]!!.jsonArray
            .mapNotNull { it as? JsonObject }
            .first {
                it["tag"]?.jsonPrimitive?.contentOrNull ==
                    "out-profile_yt-dnsmod"
            }
        assertEquals(12000, dnsmod["timeoutMs"]!!.jsonPrimitive.content.toInt())
    }

    private val options = XrayJsonBuilder.BuildOptions(
        appInbounds = listOf(
            XrayJsonBuilder.AppInbound("app-in-yt", 24101, "profile:yt"),
        ),
        customRuleOutbounds = mapOf("profile:yt" to serverlessRaw),
    )

    @Test fun assemblePathRepinsResolverHost() {
        assertRepin(parse(XrayJsonBuilder.buildEngineFront(
            XrayJsonBuilder.EngineFront(port = 10900), options = options,
        )))
    }

    @Test fun normalizePathRepinsResolverHost() {
        assertRepin(parse(XrayJsonBuilder.normalizeRawJson(
            serverlessRaw, options = options,
        )))
    }

    @Test fun twoServerlessLanesShareOneFakeipServer() {
        val lanes = PerAppFront.lanes(
            mapOf(
                "com.google.android.youtube" to "yt",
                "com.instagram.android" to "ig",
                "com.example.plain" to "p1",
            ),
            serverlessProfileIds = setOf("yt", "ig"),
            rawInjectedProfileIds = setOf("yt", "ig"),
            pureServerlessProfileIds = setOf("yt", "ig"),
        )
        val main = """
            {"inbounds":[{"type":"tun","tag":"tun-in"}],
             "dns":{"servers":[{"type":"udp","tag":"plain","server":"9.9.9.9"}],
                    "final":"plain"},
             "outbounds":[{"type":"direct","tag":"direct"}],
             "route":{"rules":[{"action":"sniff"}],"final":"direct"}}
        """.trimIndent()
        listOf(
            PerAppFront.build(lanes, defaultXrayPort = 10808, auth = null),
            PerAppFront.mergeIntoSingBoxMain(main, lanes, auth = null),
        ).forEach { built ->
            val guarded = parse(SingBoxConfigs.guardForDevice(built, hijackDns = false))
            val dns = guarded["dns"]!!.jsonObject
            val servers = dns["servers"]!!.jsonArray.map { it.jsonObject }
            val tags = servers.map { it["tag"]!!.jsonPrimitive.content }
            assertEquals(tags.size, tags.toSet().size)
            val fakeips = servers.filter {
                it["type"]?.jsonPrimitive?.contentOrNull == "fakeip"
            }
            assertEquals(1, fakeips.size)
            assertEquals(
                PerAppFront.FAKEIP_DNS_TAG,
                fakeips.single()["tag"]!!.jsonPrimitive.content,
            )
            val rules = dns["rules"]!!.jsonArray.map { it.jsonObject }
            listOf("com.google.android.youtube", "com.instagram.android")
                .forEach { pkg ->
                    assertTrue(rules.any { rule ->
                        rule["server"]?.jsonPrimitive?.contentOrNull ==
                            PerAppFront.FAKEIP_DNS_TAG &&
                            rule["package_name"]!!.jsonArray
                                .map { it.jsonPrimitive.content }
                                .contains(pkg)
                    })
                }
        }
    }

    @Test fun sohrabCritiqueChecks() {
        val rawBefore = serverlessRaw
        val built = XrayJsonBuilder.buildEngineFront(
            XrayJsonBuilder.EngineFront(port = 10900), options = options,
        )
        // Deep copy: stored serverless-main raw never mutated.
        assertEquals(rawBefore, serverlessRaw)
        val root = parse(built)
        val outbounds = root["outbounds"]!!.jsonArray.map { it.jsonObject }
        val tags = outbounds.map { it["tag"]!!.jsonPrimitive.content }
        assertEquals(tags.size, tags.toSet().size)
        // Clone tags lane-prefixed, no main-tag collision.
        assertTrue("out-profile_yt" in tags)
        assertTrue("out-profile_yt-dns" in tags)
        assertFalse("tls-repack-dns" in tags)
        assertFalse("tcp-oob-try" in tags)
        // No oob masks reimported.
        assertFalse(built.contains("\"type\": \"oob\""))
        assertFalse(built.contains("\"type\":\"oob\""))
        val rules = root["routing"]!!.jsonObject["rules"]!!.jsonArray
            .map { it.jsonObject }
        // Adult block first.
        assertEquals("block", rules.first()["outboundTag"]!!.jsonPrimitive.content)
        // DNS-module rule scoped to the lane dnsmod tag only.
        val dnsRules = rules.filter {
            it["outboundTag"]?.jsonPrimitive?.contentOrNull == "out-profile_yt-dns"
        }
        assertEquals(1, dnsRules.size)
        assertEquals(
            listOf("out-profile_yt-dnsmod"),
            dnsRules.single()["inboundTag"]!!.jsonArray
                .map { it.jsonPrimitive.content },
        )
        // No fixed local h2c port in cloned dns server.
        val dnsmod = root["dns"]!!.jsonObject["servers"]!!.jsonArray
            .mapNotNull { it as? JsonObject }
            .first {
                it["tag"]?.jsonPrimitive?.contentOrNull == "out-profile_yt-dnsmod"
            }
        assertEquals(null, dnsmod["port"])
        // Front: QUIC reject + AAAA fail-closed for lane packages.
        val lanes = PerAppFront.lanes(
            mapOf("com.google.android.youtube" to "yt"),
            serverlessProfileIds = setOf("yt"),
            rawInjectedProfileIds = setOf("yt"),
            pureServerlessProfileIds = setOf("yt"),
        )
        val front = parse(SingBoxConfigs.guardForDevice(
            PerAppFront.build(lanes, defaultXrayPort = 10808, auth = null),
            hijackDns = false,
        ))
        val routeRules = front["route"]!!.jsonObject["rules"]!!.jsonArray
            .map { it.jsonObject }
        assertTrue(routeRules.any {
            it["action"]?.jsonPrimitive?.contentOrNull == "reject" &&
                it["network"]?.jsonPrimitive?.contentOrNull == "udp" &&
                it["port"]?.jsonPrimitive?.contentOrNull == "443"
        })
        val dnsRulesFront = front["dns"]!!.jsonObject["rules"]!!.jsonArray
            .map { it.jsonObject }
        assertTrue(dnsRulesFront.any {
            it["action"]?.jsonPrimitive?.contentOrNull == "predefined" &&
                it["query_type"]!!.jsonArray
                    .map { q -> q.jsonPrimitive.content }.contains("AAAA")
        })
    }
}

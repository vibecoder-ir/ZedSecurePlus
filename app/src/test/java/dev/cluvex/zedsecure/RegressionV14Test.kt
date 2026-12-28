package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.domain.config.AdultBlock
import dev.cluvex.zedsecure.domain.config.DomainKillSwitch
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
 * v14, proven by the v13 A54 log: Serverless main started but every
 * DNS dial died EOF on the injected family DoH (dns-module ->
 * tcp-oob-try), and the per-app front hijacked all app DNS into its
 * family resolver detouring via the default lane. Fix: Serverless
 * keeps its own dns + own DNS routing exactly upstream (adult
 * geosite rule first, port-53 hijack into its own dns-module, lanes
 * and kill switch still merge); the front never hijacks DNS, a
 * sing-box main still does. Non-serverless raw is untouched.
 */
class RegressionV14Test {

    private fun parse(json: String): JsonObject =
        Json.parseToJsonElement(json).jsonObject

    private fun xrayRules(root: JsonObject): List<JsonObject> =
        root["routing"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }

    private fun inboundTags(rule: JsonObject): List<String> =
        when (val tags = rule["inboundTag"]) {
            is JsonArray -> tags.map { it.jsonPrimitive.content }
            else -> listOfNotNull(tags?.jsonPrimitive?.contentOrNull)
        }

    // Shape of his Serverless config from the v13 log: masked
    // freedoms, dns-module with own resolver, no own dns rule.
    private val serverlessRaw = """
        {"inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":10808}],
         "outbounds":[
           {"tag":"tcp-oob-try","protocol":"freedom","settings":{"domainStrategy":"UseIP"},
            "streamSettings":{"finalmask":{"tcp":[{"type":"fragment"}]}}},
           {"tag":"tcp-direct","protocol":"freedom","settings":{"domainStrategy":"AsIs"}},
           {"tag":"dns-out","protocol":"dns"},
           {"tag":"block","protocol":"blackhole"}],
         "dns":{"tag":"dns-module","queryStrategy":"UseIP",
                "servers":[{"address":"https://dns.google/dns-query","tag":"remote"}],
                "hosts":{"example.com":"1.2.3.4"}},
         "routing":{"domainStrategy":"AsIs","rules":[
           {"type":"field","port":"443","outboundTag":"tcp-oob-try"},
           {"type":"field","outboundTag":"tcp-direct"}]}}
    """.trimIndent()

    @Test
    fun serverlessKeepsOwnDnsAndNoPrependedDnsModuleRule() {
        val out = XrayJsonBuilder.normalizeRawJson(serverlessRaw)
        val root = parse(out)
        // Own dns verbatim: resolver, hosts, queryStrategy.
        val dns = root["dns"]!!.jsonObject
        assertEquals("UseIP", dns["queryStrategy"]!!.jsonPrimitive.content)
        assertEquals(
            "https://dns.google/dns-query",
            dns["servers"]!!.jsonArray[0].jsonObject["address"]!!.jsonPrimitive.content,
        )
        assertEquals(
            "1.2.3.4",
            dns["hosts"]!!.jsonObject["example.com"]!!.jsonPrimitive.content,
        )
        assertFalse(out.contains(AdultBlock.FAMILY_DOH))
        assertFalse(out.contains("zed-family-dns-out"))
        val rules = xrayRules(root)
        // Adult geosite/keyword rule first.
        assertEquals(
            AdultBlock.XRAY_BLOCK_TAG,
            rules[0]["outboundTag"]!!.jsonPrimitive.content,
        )
        // No prepended dns-module rule: own rules decide egress.
        assertFalse(rules.any { "dns-module" in inboundTags(it) })
        // Port 53 from app inbounds hijacked into own dns-module.
        val hijack = rules.first {
            it["port"]?.jsonPrimitive?.contentOrNull == "53"
        }
        assertEquals("dns-out", hijack["outboundTag"]!!.jsonPrimitive.content)
        assertTrue("socks-in" in inboundTags(hijack))
        assertFalse("dns-module" in inboundTags(hijack))
        // Own rules preserved verbatim after the prepended block.
        assertEquals(
            listOf("tcp-oob-try", "tcp-direct"),
            rules.takeLast(2).map { it["outboundTag"]!!.jsonPrimitive.content },
        )
    }

    @Test
    fun serverlessOwnDnsRulePreservedExactly() {
        val raw = serverlessRaw.replace(
            """{"type":"field","port":"443","outboundTag":"tcp-oob-try"}""",
            """{"type":"field","inboundTag":["dns-module"],"outboundTag":"tcp-direct"},
               {"type":"field","port":"443","outboundTag":"tcp-oob-try"}""",
        )
        val rules = xrayRules(parse(XrayJsonBuilder.normalizeRawJson(raw)))
        val dnsRules = rules.filter { "dns-module" in inboundTags(it) }
        assertEquals(1, dnsRules.size)
        assertEquals("tcp-direct", dnsRules[0]["outboundTag"]!!.jsonPrimitive.content)
    }

    @Test
    fun serverlessLanesAndKillSwitchStillMerge() {
        val out = XrayJsonBuilder.normalizeRawJson(
            serverlessRaw,
            options = XrayJsonBuilder.BuildOptions(
                appInbounds = listOf(
                    XrayJsonBuilder.AppInbound("app-in-a", 24101, "profile:a"),
                ),
                laneSocksOutbounds = mapOf(
                    "profile:a" to XrayJsonBuilder.LaneSocks(10900),
                ),
                killSwitchLists = DomainKillSwitch.listsOf(
                    listOf("blocked.example"), emptyList(),
                ),
            ),
        )
        val root = parse(out)
        val rules = xrayRules(root)
        assertEquals(
            AdultBlock.XRAY_BLOCK_TAG,
            rules[0]["outboundTag"]!!.jsonPrimitive.content,
        )
        // Lane inbound + lane rule + lane port-53 hijack present.
        val inbounds = root["inbounds"]!!.jsonArray.map { it.jsonObject }
        assertTrue(inbounds.any {
            it["tag"]?.jsonPrimitive?.contentOrNull == "app-in-a"
        })
        assertTrue(rules.any {
            "app-in-a" in inboundTags(it) &&
                it["outboundTag"]?.jsonPrimitive?.contentOrNull == "out-profile_a"
        })
        assertTrue(rules.any {
            "app-in-a" in inboundTags(it) &&
                it["port"]?.jsonPrimitive?.contentOrNull == "53" &&
                it["outboundTag"]?.jsonPrimitive?.contentOrNull == "dns-out"
        })
        // Kill-switch rule merged, own dns still verbatim.
        assertTrue(rules.any {
            it["outboundTag"]?.jsonPrimitive?.contentOrNull ==
                DomainKillSwitch.XRAY_BLOCK_TAG
        })
        assertFalse(out.contains(AdultBlock.FAMILY_DOH))
    }

    @Test
    fun nonServerlessRawStillGetsFamilyDns() {
        val raw = """
        {"inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":10808}],
         "outbounds":[
           {"tag":"proxy","protocol":"vless","settings":{"vnext":[
             {"address":"example.com","port":443,"users":[{"id":"11111111-1111-1111-1111-111111111111"}]}]}},
           {"tag":"direct","protocol":"freedom"},
           {"tag":"block","protocol":"blackhole"}],
         "dns":{"tag":"dns-module","servers":["https://dns.google/dns-query"]},
         "routing":{"rules":[{"type":"field","port":"443","outboundTag":"proxy"}]}}
        """.trimIndent()
        val out = XrayJsonBuilder.normalizeRawJson(raw)
        assertTrue(out.contains(AdultBlock.FAMILY_DOH))
        val rules = xrayRules(parse(out))
        // dns-module egress rule still prepended for non-serverless.
        assertTrue(rules.any {
            "dns-module" in inboundTags(it) &&
                it["outboundTag"]?.jsonPrimitive?.contentOrNull == "proxy"
        })
    }

    @Test
    fun perAppFrontNeverHijacksDnsSingBoxMainStillDoes() {
        val front = SingBoxConfigs.guardForDevice(
            PerAppFront.build(
                PerAppFront.lanes(mapOf("com.google.android.youtube" to "p1")),
                defaultXrayPort = 10808,
                auth = null,
            ),
            hijackDns = false,
        )
        val frontRules = parse(front)["route"]!!.jsonObject["rules"]!!
            .jsonArray.map { it.jsonObject }
        assertFalse(frontRules.any {
            it["action"]?.jsonPrimitive?.contentOrNull == "hijack-dns"
        })
        // Adult reject + lane package rule still there, in order.
        val adult = frontRules.indexOfFirst { it.containsKey("domain_keyword") }
        val lane = frontRules.indexOfFirst {
            (it["package_name"] as? JsonArray)
                ?.any { p -> p.jsonPrimitive.content == "com.google.android.youtube" } == true
        }
        assertTrue(adult in 0 until lane)

        // Even a front config that somehow carries hijack-dns loses it.
        val poisoned = front.replace(
            "\"action\":\"sniff\"",
            "\"action\":\"sniff\"},{\"protocol\":\"dns\",\"action\":\"hijack-dns\"",
        )
        val cleaned = SingBoxConfigs.guardForDevice(poisoned, hijackDns = false)
        assertFalse(cleaned.contains("hijack-dns"))

        // Sing-box main (default): hijack + family resolver kept.
        val main = SingBoxConfigs.guardForDevice(
            """{"inbounds":[{"type":"tun","tag":"tun-in"}],
                "outbounds":[{"type":"direct","tag":"direct"}],
                "route":{"rules":[],"final":"direct"}}""",
        )
        val mainRoot = parse(main)
        val mainRules = mainRoot["route"]!!.jsonObject["rules"]!!
            .jsonArray.map { it.jsonObject }
        assertTrue(mainRules.any {
            it["action"]?.jsonPrimitive?.contentOrNull == "hijack-dns"
        })
        val servers = mainRoot["dns"]!!.jsonObject["servers"]!!.jsonArray
            .map { it.jsonObject }
        assertTrue(servers.any {
            it["tls"]?.jsonObject?.get("server_name")
                ?.jsonPrimitive?.contentOrNull == AdultBlock.FAMILY_DOH_HOST
        })
    }
}

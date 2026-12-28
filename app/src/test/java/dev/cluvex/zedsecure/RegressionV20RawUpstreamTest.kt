package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.domain.config.AdultBlock
import dev.cluvex.zedsecure.domain.config.LocalProxyAuth
import dev.cluvex.zedsecure.domain.config.XrayJsonBuilder
import kotlinx.serialization.json.Json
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
 * v20 line-by-line diff vs upstream clean ZedSecurePlus (local
 * zedsecureplus-fork): Serverless/MITM raw keeps own DNS, inbounds
 * and routing verbatim apart from (a) adult rule first, (b) per-app
 * lane inbounds/rules, (c) mycert.* names. No forced sniffing, no
 * port-53 hijack, no synthesized domainStrategy/dns block/dns
 * outbound. Upstream's own transforms (first-local-inbound port
 * rewrite, sanitizeOutbound, stats/policy, quiet log) stay.
 */
class RegressionV20RawUpstreamTest {

    private fun parse(json: String): JsonObject =
        Json.parseToJsonElement(json).jsonObject

    private val mitmRaw = """
        {"remarks":"MITM-DomainFronting-v29-oob",
         "inbounds":[
           {"tag":"mixed-in","listen":"127.0.0.1","port":10808,"protocol":"mixed",
            "settings":{"udp":true},
            "sniffing":{"enabled":true,"destOverride":["tls"],"routeOnly":true}},
           {"tag":"tls-decrypt-h11","listen":"127.0.0.1","port":11666,"protocol":"tunnel",
            "settings":{"network":"tcp","rewritePort":443,"followRedirect":true},
            "streamSettings":{"security":"tls","tlsSettings":{"alpn":["http/1.1","h2"],
              "certificates":[{"usage":"issue","certificateFile":"mycert.crt","keyFile":"mycert.key"}]}}}],
         "outbounds":[
           {"tag":"direct","protocol":"freedom"},
           {"tag":"to-mitm","protocol":"socks","settings":{"servers":[
             {"address":"127.0.0.1","port":11666}]}}],
         "routing":{"rules":[
           {"type":"field","inboundTag":["mixed-in"],"port":"53","outboundTag":"direct"},
           {"type":"field","outboundTag":"to-mitm"}]}}
    """.trimIndent()

    @Test
    fun mitmRawUpstreamVerbatimApartFromAdultFirst() {
        val root = parse(XrayJsonBuilder.normalizeRawJson(mitmRaw))
        val inbounds = root["inbounds"]!!.jsonArray.map { it.jsonObject }
        // Own sniffing untouched: no http/quic/fakedns forced in.
        val mixed = inbounds.first { it["tag"]!!.jsonPrimitive.content == "mixed-in" }
        val sniffing = mixed["sniffing"]!!.jsonObject
        assertEquals(
            listOf("tls"),
            sniffing["destOverride"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
        assertEquals("true", sniffing["routeOnly"]!!.jsonPrimitive.content)
        // tls-decrypt inbound preserved, mycert names stay.
        val decrypt = inbounds.first {
            it["tag"]!!.jsonPrimitive.content == "tls-decrypt-h11"
        }
        assertEquals("11666", decrypt["port"]!!.jsonPrimitive.content)
        assertTrue(decrypt.toString().contains("mycert.crt"))
        assertTrue(decrypt.toString().contains("mycert.key"))
        // No dns block injected, no dns outbound injected.
        assertFalse(root.containsKey("dns"))
        val outboundTags = root["outbounds"]!!.jsonArray
            .map { it.jsonObject["tag"]!!.jsonPrimitive.content }
        assertFalse(outboundTags.any { it.contains("dns-out") })
        assertTrue(AdultBlock.XRAY_BLOCK_TAG in outboundTags)
        // Routing: adult first, then own rules verbatim (incl. own
        // port-53 rule); no synthesized domainStrategy.
        val routing = root["routing"]!!.jsonObject
        assertFalse(routing.containsKey("domainStrategy"))
        val rules = routing["rules"]!!.jsonArray.map { it.jsonObject }
        assertEquals(3, rules.size)
        assertEquals(
            AdultBlock.XRAY_BLOCK_TAG,
            rules[0]["outboundTag"]!!.jsonPrimitive.content,
        )
        assertEquals("53", rules[1]["port"]!!.jsonPrimitive.content)
        assertEquals("direct", rules[1]["outboundTag"]!!.jsonPrimitive.content)
        assertEquals("to-mitm", rules[2]["outboundTag"]!!.jsonPrimitive.content)
        // Upstream transforms stay: stats/policy injected.
        assertTrue(root.containsKey("stats"))
        assertTrue(root.containsKey("policy"))
    }

    @Test
    fun serverlessNoSniffingSynthesizedWhenAbsent() {
        val raw = """
            {"inbounds":[{"tag":"socks-in","protocol":"socks","port":10808}],
             "outbounds":[{"tag":"direct","protocol":"freedom"}],
             "dns":{"tag":"dns-module","servers":["https://dns.google/dns-query"]},
             "routing":{"rules":[{"type":"field","outboundTag":"direct"}]}}
        """.trimIndent()
        val root = parse(XrayJsonBuilder.normalizeRawJson(raw))
        val inbound = root["inbounds"]!!.jsonArray[0].jsonObject
        assertFalse(inbound.containsKey("sniffing"))
        val rules = root["routing"]!!.jsonObject["rules"]!!.jsonArray
            .map { it.jsonObject }
        assertFalse(rules.any {
            it["port"]?.jsonPrimitive?.contentOrNull == "53"
        })
    }

    @Test
    fun nonServerlessRawKeepsHijackAndForcedSniffing() {
        val raw = """
            {"inbounds":[{"tag":"socks-in","protocol":"socks","port":10808}],
             "outbounds":[
               {"tag":"proxy","protocol":"vless","settings":{"address":"example.com",
                "port":443,"id":"11111111-1111-1111-1111-111111111111"}},
               {"tag":"direct","protocol":"freedom"}],
             "routing":{"rules":[{"type":"field","outboundTag":"proxy"}]}}
        """.trimIndent()
        val root = parse(XrayJsonBuilder.normalizeRawJson(raw))
        val inbound = root["inbounds"]!!.jsonArray[0].jsonObject
        assertEquals(
            "true",
            inbound["sniffing"]!!.jsonObject["enabled"]!!.jsonPrimitive.content,
        )
        val rules = root["routing"]!!.jsonObject["rules"]!!.jsonArray
            .map { it.jsonObject }
        assertTrue(rules.any {
            it["port"]?.jsonPrimitive?.contentOrNull == "53"
        })
    }

    @Test
    fun speedtestRawDropsRoutingLikeUpstream() {
        val root = parse(
            XrayJsonBuilder.normalizeRawJson(mitmRaw, forSpeedtest = true),
        )
        assertFalse(root.containsKey("routing"))
        assertFalse(root.containsKey("dns"))
        val outboundTags = root["outbounds"]!!.jsonArray
            .map { it.jsonObject["tag"]!!.jsonPrimitive.content }
        assertFalse(AdultBlock.XRAY_BLOCK_TAG in outboundTags)
    }

    @Test
    fun secureXrayLeavesInternalPortPlusOneInboundAlone() {
        val json = """
            {"inbounds":[
              {"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":10808,
               "settings":{"auth":"noauth"}},
              {"tag":"tls-decrypt-helper","protocol":"socks","listen":"127.0.0.1",
               "port":10809,"settings":{"auth":"noauth"}},
              {"tag":"http-in","protocol":"http","listen":"127.0.0.1","port":10809,
               "settings":{}}],
             "outbounds":[{"tag":"direct","protocol":"freedom"}]}
        """.trimIndent()
        val secured = parse(
            LocalProxyAuth.secureXray(
                json, LocalProxyAuth.Credentials("zu", "zp"), port = 10808,
            ),
        )
        val byTag = secured["inbounds"]!!.jsonArray.map { it.jsonObject }
            .associateBy { it["tag"]!!.jsonPrimitive.content }
        assertEquals(
            "password",
            byTag["socks-in"]!!["settings"]!!.jsonObject["auth"]!!
                .jsonPrimitive.content,
        )
        // Internal helper on mainPort+1: auth untouched.
        assertEquals(
            "noauth",
            byTag["tls-decrypt-helper"]!!["settings"]!!.jsonObject["auth"]!!
                .jsonPrimitive.content,
        )
        // Our http sibling on mainPort+1: secured.
        assertEquals(
            "password",
            byTag["http-in"]!!["settings"]!!.jsonObject["auth"]!!
                .jsonPrimitive.content,
        )
    }
}

package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.domain.config.AppsScriptProfile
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
 * v29 (A54 v28 verdict: everything works; YouTube via a Serverless
 * lane died only under a MITM/MHR main, and MHR YouTube needs
 * "ارسال یوتیوب از رله" ON):
 *  - youtubeThroughRelay defaults ON for new/reset/import profiles;
 *    a stored explicit false stays false.
 *  - Raw MITM/Serverless main + Serverless lane: no port-53 rule
 *    into the main dns-out, lane inbound sniffing routeOnly, lane
 *    DNS server is 1.1.1.1 through the lane (never the main's own
 *    resolver). Non-serverless main+lane keeps the v28 hijack.
 *  - MHR main front: Serverless lane DNS is TCP to 1.1.1.1 through
 *    the lane; without MHR it stays UDP exactly as v28.
 */
class RegressionV29Test {

    private fun parse(json: String): JsonObject =
        Json.parseToJsonElement(json).jsonObject

    private val serverlessRaw = """
        {"remarks":"Serverless fixture",
         "inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":10808,
                      "settings":{"auth":"noauth","udp":true}}],
         "outbounds":[
           {"tag":"proxy","protocol":"freedom","settings":{"domainStrategy":"AsIs"},
            "streamSettings":{"finalmask":{"tcp":[{"type":"fragment"}]}}},
           {"tag":"direct","protocol":"freedom"},
           {"tag":"block","protocol":"blackhole"}],
         "dns":{"tag":"dns-module","servers":["8.8.8.8"]},
         "routing":{"rules":[{"type":"field","port":"53","outboundTag":"direct"}]}}
    """.trimIndent()

    @Test fun youtubeRelayDefaultOnExplicitOffKept() {
        assertTrue(AppsScriptProfile().youtubeThroughRelay)
        assertTrue(
            AppsScriptProfile(kind = AppsScriptProfile.KIND_MASTER_HTTP_RELAY)
                .normalized().youtubeThroughRelay,
        )
        assertFalse(
            AppsScriptProfile(youtubeThroughRelay = false)
                .normalized().youtubeThroughRelay,
        )
        val imported = AppsScriptProfile.parseImportJson(
            """{"url":"https://script.google.com/macros/s/AKfycb1234567890abcdefghij/exec","key":"k"}""",
        )
        assertTrue(imported!!.youtubeThroughRelay)
    }

    @Test fun rawMitmMainServerlessLaneDnsIsolated() {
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
        val rules = root["routing"]!!.jsonObject["rules"]!!.jsonArray
            .map { it.jsonObject }
        fun inboundTags(rule: JsonObject): List<String> =
            (rule["inboundTag"] as? JsonArray)
                ?.mapNotNull { it.jsonPrimitive.contentOrNull }.orEmpty()
        // No port-53 / dns-out hijack claims the lane; the generic
        // lane rule claims every port incl. 53.
        assertFalse(rules.any {
            "app-in-yt" in inboundTags(it) &&
                it["port"]?.jsonPrimitive?.contentOrNull == "53"
        })
        assertTrue(rules.any {
            "app-in-yt" in inboundTags(it) && it["port"] == null
        })
        // Lane inbound sniffing is routeOnly (IP dest preserved).
        val laneInbound = root["inbounds"]!!.jsonArray.map { it.jsonObject }
            .first { it["tag"]?.jsonPrimitive?.contentOrNull == "app-in-yt" }
        assertEquals(
            "true",
            laneInbound["sniffing"]!!.jsonObject["routeOnly"]!!
                .jsonPrimitive.content,
        )
        // Adult block still first.
        assertEquals(
            "zed-adult-block",
            rules[0]["outboundTag"]!!.jsonPrimitive.content,
        )
    }

    @Test fun frontServerlessLaneDnsNotMainResolver() {
        val lanes = PerAppFront.lanes(
            mapOf("com.google.android.youtube" to "yt"),
            serverlessProfileIds = setOf("yt"),
            rawInjectedProfileIds = setOf("yt"),
        )
        // MITM main passes its own resolver for the default route;
        // the Serverless lane must not inherit it.
        val mitmFront = parse(
            PerAppFront.build(
                lanes, defaultXrayPort = 10808, auth = null,
                dnsServers = listOf("8.8.8.8"),
            ),
        )
        val servers = mitmFront["dns"]!!.jsonObject["servers"]!!.jsonArray
            .map { it.jsonObject }
        val laneDns = servers.first {
            it["tag"]?.jsonPrimitive?.contentOrNull ==
                PerAppFront.laneDnsTag("yt")
        }
        assertEquals("1.1.1.1", laneDns["server"]!!.jsonPrimitive.content)
        // v30: TCP under every main, not just MHR (see
        // RegressionV30Test); v29 asserted UDP here.
        assertEquals("tcp", laneDns["type"]!!.jsonPrimitive.content)
        // Default route keeps the main's own resolver (v28).
        assertTrue(servers.any {
            it["server"]?.jsonPrimitive?.contentOrNull == "8.8.8.8"
        })
        // MHR main: lane DNS over TCP through the lane.
        val mhrFront = parse(
            PerAppFront.build(
                lanes, defaultXrayPort = 10808, auth = null,
                mhr = PerAppFront.MhrFront(),
            ),
        )
        val mhrLaneDns = mhrFront["dns"]!!.jsonObject["servers"]!!.jsonArray
            .map { it.jsonObject }
            .first {
                it["tag"]?.jsonPrimitive?.contentOrNull ==
                    PerAppFront.laneDnsTag("yt")
            }
        assertEquals("tcp", mhrLaneDns["type"]!!.jsonPrimitive.content)
        assertEquals("1.1.1.1", mhrLaneDns["server"]!!.jsonPrimitive.content)
        assertEquals("app-yt", mhrLaneDns["detour"]!!.jsonPrimitive.content)
    }
}

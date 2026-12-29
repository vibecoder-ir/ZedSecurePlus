package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.domain.config.PerAppFront
import dev.cluvex.zedsecure.domain.config.SingBoxConfigs
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * v24 from the v23 A54 log (13:17-13:20):
 *  - Main=apps_script: MHR forced ALPN http/1.1 only; every SNI
 *    on 216.239.38.120 answered the h1 Host/SNI split with the
 *    identical 403 HTML (17399 bytes x22), script never hit.
 *    Upstream mhrv-rs is h2-first (force_http1 defaults false),
 *    421 sticky-disables h2, then h1 fallback.
 *  - The 403 fail-fast throw sat inside the attempt try and was
 *    swallowed by its own catch ("fail-fast after 2..7" while
 *    all attempts kept running).
 *  - Main=serverless: serverless lanes DID carry TCP after the
 *    QUIC reject (YouTube 40, Instagram 27 flows) — keep that.
 *    But app DNS never reached the lanes: the TUN stack answers
 *    DNS from the front dns module (243 inbound DNS packets,
 *    detour=app-default), so lane apps resolved through the
 *    main. Lane DNS servers/rules + lane-before-MHR-blocks fix
 *    the order.
 */
class RegressionV24Test {

    private fun read(p: String) = File(p).readText()

    @Test fun mhrH2FirstWithH1Fallback() {
        val c = read("app/src/main/java/dev/cluvex/zedsecure/core/AppsScriptController.kt")
        assertTrue(c.contains("Protocol.HTTP_2, Protocol.HTTP_1_1"))
        assertTrue(c.contains("frontedH2Attempt"))
        assertTrue(c.contains("frontedHttp1Attempt"))
        // Domain fronting: Host rewrite -> h2 :authority, SNI=front.
        assertTrue(c.contains(".header(\"Host\", hostHeader)"))
        assertTrue(c.contains(".removeHeader(\"User-Agent\")"))
        // 421 sticky-disables h2, upstream-style.
        assertTrue(c.contains("response.code == 421"))
        assertTrue(c.contains("h2Disabled = true"))
        // h1 fallback keeps ALPN http/1.1 only.
        assertTrue(c.contains("applicationProtocols = arrayOf(\"http/1.1\")"))
    }

    @Test fun mhrFailFastNotSwallowed() {
        val c = read("app/src/main/java/dev/cluvex/zedsecure/core/AppsScriptController.kt")
        assertTrue(c.contains("catch (e: RelayHttpException)"))
        // Round-robin plan reaches the second pinned IP.
        assertTrue(!c.contains("attemptPlan = addresses.flatMap"))
    }

    @Test fun laneDnsDetoursThroughLaneAndSurvivesGuard() {
        val lanes = PerAppFront.lanes(
            mapOf(
                "com.google.android.youtube" to "yt",
                "com.instagram.android" to "ig",
            ),
            serverlessProfileIds = setOf("yt", "ig"),
            rawInjectedProfileIds = setOf("yt", "ig"),
        )
        val frontJson = SingBoxConfigs.guardForDevice(
            PerAppFront.build(lanes, defaultXrayPort = 10808, auth = null),
            hijackDns = false,
        )
        val root = Json.parseToJsonElement(frontJson).jsonObject
        val dns = root["dns"]!!.jsonObject
        val servers = dns["servers"]!!.jsonArray.map { it.jsonObject }
        lanes.forEach { lane ->
            val server = servers.first {
                it["tag"]!!.jsonPrimitive.content == PerAppFront.laneDnsTag(lane.profileId)
            }
            // v30: Serverless lane DNS is TCP (UDP/53 left
            // direct and was poisoned); v24 asserted UDP.
            assertEquals("tcp", server["type"]!!.jsonPrimitive.content)
            assertEquals(lane.outboundTag, server["detour"]!!.jsonPrimitive.content)
        }
        val dnsRules = dns["rules"]!!.jsonArray.map { it.jsonObject }
        lanes.forEach { lane ->
            assertTrue(dnsRules.any {
                it["server"]?.jsonPrimitive?.content ==
                    PerAppFront.laneDnsTag(lane.profileId) &&
                    it["package_name"]!!.jsonArray
                        .map { p -> p.jsonPrimitive.content } == lane.packages
            })
        }
        // Default DNS still detours through the default lane.
        assertTrue(servers.any {
            it["detour"]?.jsonPrimitive?.content == PerAppFront.DEFAULT_TAG
        })
    }

    @Test fun laneRulesBeforeMhrBlocksAndSplit() {
        val lanes = PerAppFront.lanes(
            mapOf("com.google.android.youtube" to "yt"),
            serverlessProfileIds = setOf("yt"),
            rawInjectedProfileIds = setOf("yt"),
        )
        val json = PerAppFront.build(
            lanes,
            defaultXrayPort = 10808,
            auth = null,
            mhr = PerAppFront.MhrFront(
                splitMode = "only_selected",
                splitPackages = listOf("com.google.android.youtube"),
            ),
        )
        val rules = Json.parseToJsonElement(json).jsonObject["route"]!!
            .jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        val laneRule = rules.indexOfFirst {
            it["outbound"]?.jsonPrimitive?.content == "app-yt"
        }
        val quicReject = rules.indexOfFirst {
            it["network"]?.jsonPrimitive?.content == "udp" &&
                it["port"]?.jsonPrimitive?.content == "443" &&
                it["action"]?.jsonPrimitive?.content == "reject" &&
                it.containsKey("package_name")
        }
        val splitRule = rules.indexOfFirst {
            it["outbound"]?.jsonPrimitive?.content == PerAppFront.DEFAULT_TAG &&
                it.containsKey("package_name")
        }
        assertTrue(quicReject in 0 until laneRule)
        assertTrue(splitRule == -1 || laneRule < splitRule)
    }
}

package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.domain.config.AdultBlock
import dev.cluvex.zedsecure.domain.config.ConfigParser
import dev.cluvex.zedsecure.domain.config.PerAppFront
import dev.cluvex.zedsecure.domain.config.SingBoxConfigs
import dev.cluvex.zedsecure.domain.config.XrayJsonBuilder
import java.io.File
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
 * v22: MHR upstream fixes + Serverless per-app lane DNS/registration.
 *
 * A) MHR: exec no query (upstream), ping = real example.com fetch judged on
 * s/e, JSON extracted from HTML-wrapped 200 before the html retry
 * check, nested retry (all SNI on pinned 216.239.38.120 first,
 * then next IP), no gz/z envelope, upstream headers (no
 * ZedSecure UA, Accept json/text/plain/*, keep-alive), redirects
 * up to 5 hops, in-app test button with exact status + Persian
 * 403 guidance (Anyone / Execute as Me / Deployment ID).
 *
 * B) Serverless lane DNS EOF 1.1.1.1:443: the sing-box front and
 * the lane Xray config must not DoH-hijack a Serverless lane; it
 * keeps its own DNS like a Serverless main. Final front JSON has
 * no cloudflare-dns DoH and no hijack-dns.
 *
 * B2) Raw/serverless lanes register eager via their injected
 * lane inbound (evidence: serverless main worked, youtube/
 * instagram flows for raw lanes b1492/8aa8 warned "no lazy
 * engine registered"); the service verifies the injected inbound
 * exists in the final JSON before starting any core/front, so
 * the front never routes an assigned app at a dead SOCKS port.
 */
class RegressionV22MhrServerlessLaneTest {

    private fun parse(json: String): JsonObject =
        Json.parseToJsonElement(json).jsonObject

    private fun source(relative: String): String {
        var dir: File? = File(System.getProperty("user.dir")).absoluteFile
        while (dir != null) {
            for (candidate in listOf(
                File(dir, relative),
                File(dir, "app/$relative"),
                File(dir, "shared/$relative"),
            )) {
                if (candidate.isFile) return candidate.readText()
            }
            dir = dir.parentFile
        }
        error("source not found: $relative from ${System.getProperty("user.dir")}")
    }

    private val controller by lazy {
        source("src/main/java/dev/cluvex/zedsecure/core/AppsScriptController.kt")
    }
    private val service by lazy {
        source("src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt")
    }
    private val planner by lazy {
        source("src/main/java/dev/cluvex/zedsecure/core/StartPlanner.kt")
    }
    private val sheet by lazy {
        source("src/commonMain/kotlin/dev/cluvex/zedsecure/ui/servers/RelaySheets.kt")
    }

    // ---- A. MHR ---------------------------------------------------

    @Test fun mhrExecHlEnPingFetchNoGzUpstreamHeaders() {
        assertTrue(!controller.contains("execQuery = when"))
        assertTrue(controller.contains("\"r\", true"))
        assertTrue(controller.contains("execQuery"))
        // Ping is the real small fetch, judged on s/e only.
        val ping = controller.substring(
            controller.indexOf("private fun pingOnce"),
            controller.indexOf("fun testOnce"),
        )
        assertTrue(ping.contains(".put(\"m\", \"GET\")"))
        assertTrue(ping.contains(".put(\"u\", \"https://example.com/\")"))
        assertTrue(ping.contains(".put(\"h\", JSONObject())"))
        assertTrue(ping.contains(".put(\"r\", false)"))
        assertFalse(
            ping.substringBefore("return \"http=").contains("optBoolean(\"ok\")"),
        )
        // No gz flag / z envelope for MHR; Zyrln keeps both.
        assertTrue(
            controller.contains(
                "if (clean.kind != AppsScriptProfile.KIND_MASTER_HTTP_RELAY) {\n" +
                    "            payload.put(\"gz\", 1)",
            ),
        )
        val decode = controller.substring(
            controller.indexOf("private fun decodeRelayBody"),
            controller.indexOf("private fun extractJsonObject"),
        )
        assertTrue(decode.indexOf("KIND_MASTER_HTTP_RELAY") < decode.indexOf("optString(\"z\")"))
        // Upstream headers: no ZedSecure UA on the MHR branch,
        // Accept json/text/plain/*, Connection keep-alive.
        val headers = controller.substring(
            controller.indexOf("if (isMhr) {\n                    // Upstream MHR headers"),
            controller.indexOf("head.append(\"Accept-Encoding: gzip"),
        )
        assertFalse(
            headers.substringBefore("} else {")
                .contains("head.append(\"User-Agent:"),
        )
        assertTrue(headers.contains("Accept: application/json, text/plain, */*"))
        assertTrue(controller.contains("\"Connection: keep-alive"))
    }

    @Test fun mhrExtractJsonNestedRetryRedirects() {
        // HTML-wrapped 200 extracted BEFORE the html retry check.
        val fronted = controller.substring(
            controller.indexOf("runCatching { tls.close() }"),
            controller.indexOf("val trimmed = responseBody"),
        )
        assertTrue(fronted.contains("status in 200..299"))
        assertTrue(fronted.contains("extractJsonObject(responseBody.decodeToString())"))
        assertTrue(controller.contains("private fun extractJsonObject"))
        // Nested retry: all SNI on pinned 216.239.38.120 first.
        assertTrue(controller.contains("listOf(\"216.239.38.120\", clean.googleIp)"))
        assertTrue(
            controller.contains(
                "addresses.flatMap { address -> snis.map { front -> front to address } }",
            ),
        )
        // Redirects up to 5 hops, relative Location resolved.
        assertTrue(controller.contains("const val MAX_REDIRECT_HOPS = 5"))
        assertTrue(controller.contains("for (hop in 0..MAX_REDIRECT_HOPS)"))
        assertTrue(controller.contains("currentUri.resolve(location)"))
        assertTrue(controller.contains("stage=relay-redirect hop="))
    }

    @Test fun mhrTestButtonExactStatusAnd403Guidance() {
        assertTrue(controller.contains("fun testOnce("))
        assertTrue(controller.contains("RelayHttpException"))
        assertTrue(controller.contains("MHR_403_GUIDANCE_FA"))
        val profile = source(
            "src/commonMain/kotlin/dev/cluvex/zedsecure/domain/config/AppsScriptProfile.kt",
        )
        assertTrue(profile.contains("Anyone"))
        assertTrue(profile.contains("Execute as"))
        assertTrue(profile.contains("Deployment ID"))
        // Sheet: button + exact HTTP/s status + guidance on 403.
        assertTrue(sheet.contains("mhr_deployment_test"))
        assertTrue(sheet.contains("platform.testAppsScript(toTest)"))
        assertTrue(sheet.contains("result.httpStatus"))
        assertTrue(sheet.contains("result.relayStatus"))
        assertTrue(sheet.contains("result.isForbidden"))
        assertTrue(sheet.contains("MHR_403_GUIDANCE_FA"))
    }

    // ---- B. Serverless lane DNS ------------------------------------

    private val serverlessRaw = """
        {"remarks":"Serverless fixture",
         "inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":10808,
                      "settings":{"auth":"noauth","udp":true}}],
         "outbounds":[
           {"tag":"proxy","protocol":"freedom","settings":{"domainStrategy":"AsIs"}},
           {"tag":"direct","protocol":"freedom"},
           {"tag":"block","protocol":"blackhole"}],
         "dns":{"tag":"dns-module","servers":["8.8.8.8"]},
         "routing":{"rules":[{"type":"field","port":"53","outboundTag":"direct"}]}}
    """.trimIndent()

    private fun xrayRules(root: JsonObject): List<JsonObject> =
        root["routing"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }

    private fun inboundTags(rule: JsonObject): List<String> =
        (rule["inboundTag"] as? JsonArray)
            ?.mapNotNull { it.jsonPrimitive.contentOrNull }.orEmpty()

    @Test fun frontFinalJsonNoCloudflareDohNoHijackDns() {
        val lanes = PerAppFront.lanes(
            mapOf(
                "com.google.android.youtube" to "b1492",
                "com.instagram.android" to "8aa8",
            ),
            serverlessProfileIds = setOf("b1492", "8aa8"),
            rawInjectedProfileIds = setOf("b1492", "8aa8"),
        )
        assertTrue(lanes.all { it.serverless && it.rawInjected })
        val frontJson = SingBoxConfigs.guardForDevice(
            PerAppFront.build(lanes, defaultXrayPort = 10808, auth = null),
            hijackDns = false,
        )
        // Final lane front JSON: no cloudflare-dns DoH, no hijack.
        assertFalse(frontJson.contains(AdultBlock.CLOUDFLARE_DOH_HOST))
        assertFalse(frontJson.contains(AdultBlock.CLOUDFLARE_DOH))
        assertFalse(frontJson.contains("hijack-dns"))
        val root = parse(frontJson)
        val servers = root["dns"]!!.jsonObject["servers"]!!.jsonArray
            .map { it.jsonObject }
        // v30: lane DNS servers are TCP (Serverless lanes),
        // the default-route server stays UDP; all at 1.1.1.1.
        assertTrue(servers.all {
            it["server"]?.jsonPrimitive?.contentOrNull == "1.1.1.1" &&
                it["type"]?.jsonPrimitive?.contentOrNull ==
                    if ((it["tag"]?.jsonPrimitive?.contentOrNull ?: "")
                        .startsWith(PerAppFront.LANE_DNS_PREFIX)
                    ) "tcp" else "udp"
        })
        // Package rules route to the lane Xray ports (injected
        // inbounds), never to a lane engine port.
        val rules = root["route"]!!.jsonObject["rules"]!!.jsonArray
            .map { it.jsonObject }
        lanes.forEach { lane ->
            assertTrue(rules.any {
                it["outbound"]?.jsonPrimitive?.contentOrNull == lane.outboundTag &&
                    (it["package_name"] as? JsonArray)
                        ?.map { p -> p.jsonPrimitive.content } == lane.packages
            })
            val outbound = root["outbounds"]!!.jsonArray.map { it.jsonObject }
                .first { it["tag"]?.jsonPrimitive?.contentOrNull == lane.outboundTag }
            assertEquals(
                lane.xrayPort,
                outbound["server_port"]!!.jsonPrimitive.content.toInt(),
            )
        }
        // Adult reject still ahead of the lane outbound rules
        // (the blocked-app guard is also package_name, at index 0).
        val adult = rules.indexOfFirst { it.containsKey("domain_keyword") }
        val laneRule = rules.indexOfFirst {
            (it["outbound"]?.jsonPrimitive?.contentOrNull ?: "").startsWith("app-")
        }
        assertTrue(adult in 0 until laneRule)
    }

    @Test fun assembleServerlessLaneKeepsOwnDnsOtherLaneHijacked() {
        val server = ConfigParser.parse(
            "vless://11111111-1111-1111-1111-111111111111@example.com:443" +
                "?security=tls&sni=example.com&type=tcp#main",
        )
        val out = XrayJsonBuilder.build(
            server,
            options = XrayJsonBuilder.BuildOptions(
                localDns = true,
                appInbounds = listOf(
                    XrayJsonBuilder.AppInbound("app-in-b1492", 24101, "profile:b1492"),
                    XrayJsonBuilder.AppInbound("app-in-link", 24102, "profile:link"),
                ),
                customRuleOutbounds = mapOf(
                    "profile:b1492" to serverlessRaw,
                    "profile:link" to """
                        {"outbounds":[{"tag":"proxy","protocol":"vless",
                          "settings":{"vnext":[{"address":"example.org","port":443,
                            "users":[{"id":"11111111-1111-1111-1111-111111111111"}]}]}}]}
                    """.trimIndent(),
                ),
            ),
        )
        val root = parse(out)
        val rules = xrayRules(root)
        // Adult first, unchanged.
        assertEquals("block", rules[0]["outboundTag"]!!.jsonPrimitive.content)
        // Serverless lane: injected inbound + lane rule, but NO
        // port-53 rule into the shared dns-module (forced DoH).
        val inbounds = root["inbounds"]!!.jsonArray.map { it.jsonObject }
        assertTrue(inbounds.any {
            it["tag"]?.jsonPrimitive?.contentOrNull == "app-in-b1492" &&
                it["port"]?.jsonPrimitive?.contentOrNull == "24101"
        })
        assertTrue(rules.any {
            "app-in-b1492" in inboundTags(it) &&
                it["outboundTag"]?.jsonPrimitive?.contentOrNull == "out-profile_b1492" &&
                it["port"] == null
        })
        assertFalse(rules.any {
            "app-in-b1492" in inboundTags(it) &&
                it["port"]?.jsonPrimitive?.contentOrNull == "53"
        })
        // Its lifted outbound is really in the final JSON.
        assertTrue(root["outbounds"]!!.jsonArray.map { it.jsonObject }.any {
            it["tag"]?.jsonPrimitive?.contentOrNull == "out-profile_b1492"
        })
        // Non-serverless lane + main keep the dns-module hijack.
        assertTrue(rules.any {
            "app-in-link" in inboundTags(it) &&
                it["port"]?.jsonPrimitive?.contentOrNull == "53" &&
                it["outboundTag"]?.jsonPrimitive?.contentOrNull == "dns-out"
        })
        assertTrue(rules.any {
            "socks-in" in inboundTags(it) &&
                it["port"]?.jsonPrimitive?.contentOrNull == "53"
        })
    }

    @Test fun rawMainServerlessLaneNoDohHijackInjectedInbound() {
        // Non-serverless raw main + serverless lane: the lane
        // keeps its own DNS; no hijack rule may name its inbound.
        val mainRaw = """
            {"inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":10808}],
             "outbounds":[
               {"tag":"proxy","protocol":"vless","settings":{"vnext":[
                 {"address":"example.com","port":443,"users":[{"id":"11111111-1111-1111-1111-111111111111"}]}]}},
               {"tag":"direct","protocol":"freedom"},
               {"tag":"block","protocol":"blackhole"}],
             "dns":{"tag":"dns-module","servers":["8.8.8.8"]},
             "routing":{"rules":[{"type":"field","port":"443","outboundTag":"proxy"}]}}
        """.trimIndent()
        val out = XrayJsonBuilder.normalizeRawJson(
            mainRaw,
            options = XrayJsonBuilder.BuildOptions(
                appInbounds = listOf(
                    XrayJsonBuilder.AppInbound("app-in-b1492", 24101, "profile:b1492"),
                    XrayJsonBuilder.AppInbound("app-in-8aa8", 24102, "profile:8aa8"),
                ),
                customRuleOutbounds = mapOf(
                    "profile:b1492" to serverlessRaw,
                    "profile:8aa8" to serverlessRaw,
                ),
            ),
        )
        val root = parse(out)
        val rules = xrayRules(root)
        listOf("app-in-b1492" to "24101", "app-in-8aa8" to "24102")
            .forEach { (tag, port) ->
                // Injected inbound present at the exact port the
                // front dials — not a dead SOCKS port.
                assertTrue(root["inbounds"]!!.jsonArray.map { it.jsonObject }.any {
                    it["tag"]?.jsonPrimitive?.contentOrNull == tag &&
                        it["port"]?.jsonPrimitive?.contentOrNull == port
                })
                // No port-53 / dns-out rule claims this lane.
                assertFalse(rules.any {
                    tag in inboundTags(it) &&
                        (it["port"]?.jsonPrimitive?.contentOrNull == "53" ||
                            it["outboundTag"]?.jsonPrimitive?.contentOrNull == "dns-out")
                })
            }
        // Serverless main + raw lane: own DNS verbatim, no DoH
        // anywhere in the final JSON, lane inbound injected.
        val serverlessMainOut = XrayJsonBuilder.normalizeRawJson(
            serverlessRaw,
            options = XrayJsonBuilder.BuildOptions(
                appInbounds = listOf(
                    XrayJsonBuilder.AppInbound("app-in-b1492", 24101, "profile:b1492"),
                ),
                customRuleOutbounds = mapOf("profile:b1492" to serverlessRaw),
            ),
        )
        assertFalse(serverlessMainOut.contains(AdultBlock.CLOUDFLARE_DOH_HOST))
        val smRoot = parse(serverlessMainOut)
        assertTrue(smRoot["inbounds"]!!.jsonArray.map { it.jsonObject }.any {
            it["tag"]?.jsonPrimitive?.contentOrNull == "app-in-b1492"
        })
        assertFalse(xrayRules(smRoot).any {
            "app-in-b1492" in inboundTags(it) &&
                it["port"]?.jsonPrimitive?.contentOrNull == "53"
        })
    }

    @Test fun singBoxMainServerlessLaneStripsHijackAndDoh() {
        val main = """
            {"inbounds":[{"type":"tun","tag":"tun-in"},
                         {"type":"mixed","tag":"zed-local","listen":"127.0.0.1","listen_port":10808}],
             "outbounds":[{"type":"direct","tag":"direct"}],
             "route":{"rules":[{"action":"sniff"},
                                {"protocol":"dns","action":"hijack-dns"}],
                      "final":"direct"}}
        """.trimIndent()
        val lanes = PerAppFront.lanes(
            mapOf("com.google.android.youtube" to "b1492"),
            serverlessProfileIds = setOf("b1492"),
            rawInjectedProfileIds = setOf("b1492"),
        )
        val merged = PerAppFront.mergeIntoSingBoxMain(main, lanes, auth = null)
        val finalJson = SingBoxConfigs.guardForDevice(merged, hijackDns = false)
        assertFalse(finalJson.contains("hijack-dns"))
        assertFalse(finalJson.contains(AdultBlock.CLOUDFLARE_DOH_HOST))
        // Non-serverless lane on a sing-box main: hijack + DoH kept.
        val plainLanes = PerAppFront.lanes(
            mapOf("com.google.android.youtube" to "p1"),
        )
        val plainFinal = SingBoxConfigs.guardForDevice(
            PerAppFront.mergeIntoSingBoxMain(main, plainLanes, auth = null),
        )
        assertTrue(plainFinal.contains("hijack-dns"))
        assertTrue(plainFinal.contains(AdultBlock.CLOUDFLARE_DOH_HOST))
    }

    // ---- B2. Raw lane registration ---------------------------------

    @Test fun rawLanesRegisteredInjectedNotLazyEngine() {
        // Planner classifies raw/link lanes and marks them.
        assertTrue(planner.contains("rawInjectedLaneIds"))
        assertTrue(
            planner.contains(
                "assignments, serverlessLaneIds, rawInjectedLaneIds, degradedReasons",
            ),
        )
        assertTrue(planner.contains("raw lanes registered via injected inbound"))
        // Service registers them eager even with zero engines,
        // and the flow listener routes them via the injected
        // inbound instead of warning "no lazy engine registered".
        assertTrue(service.contains("private fun registerRawLanes()"))
        assertTrue(service.contains("route=injected-inbound"))
        val startEngines = service.substring(
            service.indexOf("private fun startLaneEngines("),
            service.indexOf("private fun startLaneEnginesEager"),
        )
        assertTrue(
            startEngines.indexOf("registerRawLanes()") <
                startEngines.indexOf("engines.isEmpty()"),
        )
        assertTrue(startEngines.contains("registeredRawLanes.isNotEmpty()"))
        val listener = service.substring(
            service.indexOf("SingBoxEngine.connectionListener"),
            service.indexOf("SingBoxEngine.watchConnectionsForLazy(true)"),
        )
        assertTrue(listener.contains("registeredRawLanes[lane.profileId]"))
        assertTrue(listener.contains("routed via injected inbound"))
        assertTrue(
            listener.indexOf("routed via injected inbound") <
                listener.indexOf("no lazy engine registered"),
        )
        // Injected-inbound verification before every core/front
        // start that carries lanes: never a dead SOCKS port.
        assertTrue(service.contains("private fun verifyLaneInbounds"))
        assertTrue(service.contains("refusing to route assigned apps at a dead SOCKS port"))
        assertTrue(service.contains("verifyLaneInbounds(configJson, \"xray-main\")"))
        assertTrue(service.contains("verifyLaneInbounds(laneFront, \"singbox-lane-front\")"))
        assertTrue(service.contains("verifyLaneInbounds(front, \"engine-front\")"))
        assertTrue(service.contains("verifyLaneInbounds(front, \"aether-front\")"))
    }
}

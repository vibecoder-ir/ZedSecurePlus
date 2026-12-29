package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.domain.config.ConfigParser
import dev.cluvex.zedsecure.domain.config.PerAppFront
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
 * v22 addenda:
 *
 * A) Cross-chain main [xray, aether] + aether per-app lane used
 * to fail the WHOLE per-app plan (lane kind clashed with a chain
 * side, and the lane would have clobbered the outer controller
 * slot). Same-engine main+lane now runs on a separate lane
 * slot/port/instance dir where feasible; where not (MasterDNS
 * native singleton, Firefox same account, duplicate lane
 * engine, deleted/unresolvable profile, engine-config failure)
 * that lane alone degrades blocked (log + Failed/Degraded
 * status), never the whole plan, never riding the main config.
 *
 * B) Geph/Firefox main + raw lane 8aa8: raw registration via the
 * injected lane inbound in the engine front (already fixed,
 * pinned here so it cannot regress).
 *
 * C) MITM lane with multiple paired apps stopped responding:
 * the raw MITM shape (tls-decrypt inbounds, routing, own DNS)
 * was dropped when lifted as a lane, the shared lane inbound
 * handshake policy was 4s, FrontCore never ensured mycert.*,
 * and the MHR MITM relay had unbounded clients / per-attempt
 * timeouts. The MITM shape is now cloned beside the shared
 * lane inbound on unique ports, CA ensured on every core,
 * DNS/QUIC guarded, and relay concurrency/timeouts bounded.
 */
class RegressionV22CrossChainMitmLaneTest {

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

    private val planner by lazy {
        source("src/main/java/dev/cluvex/zedsecure/core/StartPlanner.kt")
    }
    private val service by lazy {
        source("src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt")
    }

    private val mitmRaw = """
        {"remarks":"MITM-DomainFronting-v29-oob",
         "inbounds":[
           {"tag":"mixed-in","listen":"127.0.0.1","port":10808,"protocol":"mixed",
            "settings":{"udp":true},
            "sniffing":{"enabled":true,"destOverride":["tls"],"routeOnly":true}},
           {"tag":"tls-decrypt-h11","listen":"127.0.0.1","port":11666,"protocol":"tunnel",
            "settings":{"network":"tcp","rewritePort":443,"followRedirect":true},
            "streamSettings":{"security":"tls","tlsSettings":{"alpn":["http/1.1","h2"],
              "certificates":[{"usage":"issue","certificateFile":"mycert.crt","keyFile":"mycert.key"}]}}},
           {"tag":"tls-decrypt-h211","listen":"127.0.0.1","port":11777,"protocol":"tunnel",
            "settings":{"network":"tcp","rewritePort":443,"followRedirect":true},
            "streamSettings":{"security":"tls","tlsSettings":{"alpn":["h2","http/1.1"],
              "certificates":[{"usage":"issue","certificateFile":"./mycert.crt","keyFile":"assets/mycert.key"}]}}}],
         "outbounds":[
           {"tag":"direct","protocol":"freedom",
            "streamSettings":{"finalmask":{"tcp":[{"type":"fragment"}]}}},
           {"tag":"block","protocol":"blackhole"},
           {"tag":"to-mitm","protocol":"socks","mux":{"enabled":true},
            "settings":{"servers":[{"address":"127.0.0.1","port":11666}]}},
           {"tag":"to-mitm-h2","protocol":"socks",
            "settings":{"servers":[{"address":"127.0.0.1","port":11777}]}}],
         "dns":{"tag":"dns-module","servers":["8.8.8.8"]},
         "routing":{"rules":[
           {"type":"field","inboundTag":["mixed-in"],"port":"53","outboundTag":"direct"},
           {"type":"field","inboundTag":["tls-decrypt-h11","tls-decrypt-h211"],
            "outboundTag":"direct"},
           {"type":"field","outboundTag":"to-mitm"}]}}
    """.trimIndent()

    private fun inbounds(root: JsonObject): List<JsonObject> =
        root["inbounds"]!!.jsonArray.map { it.jsonObject }

    private fun outbounds(root: JsonObject): List<JsonObject> =
        root["outbounds"]!!.jsonArray.map { it.jsonObject }

    private fun rules(root: JsonObject): List<JsonObject> =
        root["routing"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }

    private fun tagOf(o: JsonObject): String? =
        o["tag"]?.jsonPrimitive?.contentOrNull

    private fun inboundTags(rule: JsonObject): List<String> =
        (rule["inboundTag"] as? JsonArray)
            ?.mapNotNull { it.jsonPrimitive.contentOrNull }.orEmpty()

    // ---- A. Cross-chain same-engine lane / degrade-one-lane -----

    @Test fun crossChainAetherLaneSeparateInstanceNotWholePlanFailure() {
        // Planner: aether is a separate-instance kind; the old
        // whole-plan same-engine Failure is gone.
        assertTrue(planner.contains("SEPARATE_INSTANCE_LANE_KINDS"))
        val separate = planner.substring(
            planner.indexOf("SEPARATE_INSTANCE_LANE_KINDS = setOf("),
            planner.indexOf("val PROXY_ENGINES"),
        )
        assertTrue(separate.contains("VpnManager.KIND_AETHER"))
        assertTrue(separate.contains("VpnManager.KIND_GEPH"))
        assertFalse(separate.contains("VpnManager.KIND_MASTERDNS"))
        assertFalse(separate.contains("VpnManager.KIND_FIREFOX"))
        assertFalse(planner.contains("per_app_config_same_engine"))
        assertTrue(planner.contains("shares engine with cross-chain main"))
        assertTrue(planner.contains("separate lane instance"))
        // Degrade-one-lane reasons, all log + blocked lane.
        listOf(
            "duplicate-engine:", "same-engine-as-chain:",
            "same-engine-as-main:", "unresolvable:",
            "engine-config-failed",
        ).forEach { assertTrue(it, planner.contains(it)) }
        assertTrue(planner.contains("degraded lanes (blocked, rest of plan proceeds)"))
        // Lane engines come from planned lanes only (CMD_START
        // cannot resurrect a degraded/clashing lane).
        assertTrue(planner.contains("fun laneEngines(lanes: List<PerAppFront.Lane>"))
        assertTrue(service.contains("laneEngines(perAppLanes)"))
        // Service: dedicated lane slots; lane stop/failure never
        // touches the chain carrier slot of the same kind.
        listOf(
            "private var laneAether", "private var laneGeph",
            "private var laneFirefox", "laneInstance = laneInstance",
            "private fun registerDegradedLanes()",
            "LaneReason.Degraded",
        ).forEach { assertTrue(it, service.contains(it)) }
        val stopLazy = service.substring(
            service.indexOf("private fun stopLazyLaneEngine"),
            service.indexOf("Lazy triggers + idle stop"),
        )
        assertTrue(stopLazy.contains("laneAether?.stop()"))
        assertFalse(stopLazy.contains("outerAether"))
        // Eager lane failure degrades + continues, no stopEverything.
        val eager = service.substring(
            service.indexOf("private fun startLaneEnginesEager"),
            service.indexOf("Start one lazy lane engine"),
        )
        assertTrue(eager.contains("lane degraded blocked"))
        assertFalse(eager.contains("stopEverything()"))
        // Geph lane cache is its own file (same account, two cores).
        val geph = source("src/main/java/dev/cluvex/zedsecure/core/GephController.kt")
        assertTrue(geph.contains("cache-\$instanceTag-"))
    }

    @Test fun degradedLaneBlockedOthersProceed() {
        val lanes = PerAppFront.lanes(
            mapOf(
                "com.example.a" to "aether-lane",
                "com.example.b" to "master-lane",
                "com.example.c" to "8aa8",
            ),
            rawInjectedProfileIds = setOf("8aa8"),
            degradedReasons = mapOf(
                "master-lane" to "same-engine-as-chain:master_dns",
            ),
        )
        val degraded = lanes.first { it.profileId == "master-lane" }
        assertTrue(degraded.degraded)
        assertFalse(degraded.rawInjected)
        assertTrue(lanes.first { it.profileId == "8aa8" }.rawInjected)
        assertFalse(lanes.first { it.profileId == "aether-lane" }.degraded)

        // Final Xray JSON: degraded inbound rules to block (never
        // the "proxy" fallback), no DNS hijack claims it, the
        // other lanes keep their inbounds/rules.
        val server = ConfigParser.parse(
            "vless://11111111-1111-1111-1111-111111111111@example.com:443" +
                "?security=tls&sni=example.com&type=tcp#main",
        )
        val out = XrayJsonBuilder.build(
            server,
            options = XrayJsonBuilder.BuildOptions(
                localDns = true,
                appInbounds = lanes.map {
                    XrayJsonBuilder.AppInbound(
                        it.inboundTag, it.xrayPort, "profile:${it.profileId}",
                        blocked = it.degraded,
                    )
                },
                laneSocksOutbounds = mapOf(
                    "profile:aether-lane" to XrayJsonBuilder.LaneSocks(25101),
                    "profile:master-lane" to XrayJsonBuilder.LaneSocks(25102),
                ),
                customRuleOutbounds = mapOf("profile:8aa8" to mitmRaw),
            ),
        )
        val root = parse(out)
        val allRules = rules(root)
        assertEquals("block", allRules[0]["outboundTag"]!!.jsonPrimitive.content)
        assertTrue(allRules.any {
            degraded.inboundTag in inboundTags(it) &&
                it["outboundTag"]?.jsonPrimitive?.contentOrNull == "block" &&
                it["port"] == null
        })
        assertFalse(allRules.any {
            degraded.inboundTag in inboundTags(it) &&
                it["port"]?.jsonPrimitive?.contentOrNull == "53"
        })
        assertTrue(inbounds(root).any { tagOf(it) == "app-in-8aa8" })
        assertTrue(inbounds(root).any { tagOf(it) == "app-in-aether-lane" })
    }

    // ---- B. Geph/Firefox main + raw lane 8aa8 --------------------

    @Test fun gephFirefoxMainRawLane8aa8RegisteredInjected() {
        // Engine front (Geph/Firefox main bridgeEngine path)
        // carries the raw lane's injected inbound + lifted
        // outbound; registration is main-kind agnostic.
        val front = XrayJsonBuilder.buildEngineFront(
            XrayJsonBuilder.EngineFront(port = 10940, udp = false),
            options = XrayJsonBuilder.BuildOptions(
                appInbounds = listOf(
                    XrayJsonBuilder.AppInbound("app-in-8aa8", 24102, "profile:8aa8"),
                ),
                customRuleOutbounds = mapOf("profile:8aa8" to mitmRaw),
            ),
        )
        val root = parse(front)
        assertTrue(inbounds(root).any {
            tagOf(it) == "app-in-8aa8" &&
                it["port"]?.jsonPrimitive?.contentOrNull == "24102"
        })
        assertTrue(outbounds(root).any { tagOf(it) == "out-profile_8aa8" })
        assertTrue(rules(root).any {
            "app-in-8aa8" in inboundTags(it) &&
                it["outboundTag"]?.jsonPrimitive?.contentOrNull == "out-profile_8aa8"
        })
        // Service wiring: Geph/Firefox mains bridge through the
        // engine front with perAppLanes; raw lanes register eager
        // before the engines-empty check, in both lazy modes.
        assertTrue(service.contains("private fun startGeph("))
        assertTrue(service.contains("private fun startFirefox("))
        assertTrue(service.contains("lanes = perAppLanes, plainDns = plainDns"))
        val startEngines = service.substring(
            service.indexOf("private fun startLaneEngines("),
            service.indexOf("private fun startLaneEnginesEager"),
        )
        assertTrue(
            startEngines.indexOf("registerRawLanes()") <
                startEngines.indexOf("engines.isEmpty()"),
        )
        assertTrue(planner.contains("Geph/Firefox"))
        assertTrue(planner.contains("raw lanes registered via injected inbound"))
    }

    // ---- C. Multi-app MITM lane ----------------------------------

    @Test fun multiAppMitmLaneSharedInboundClonedDecryptDnsCa() {
        // Multiple paired apps share ONE lane/inbound.
        val lanes = PerAppFront.lanes(
            mapOf(
                "com.example.browser" to "mitm1",
                "com.example.chat" to "mitm1",
                "com.example.video" to "mitm1",
            ),
            serverlessProfileIds = setOf("mitm1"),
            rawInjectedProfileIds = setOf("mitm1"),
        )
        assertEquals(1, lanes.size)
        assertEquals(3, lanes[0].packages.size)
        val lane = lanes[0]

        val server = ConfigParser.parse(
            "vless://11111111-1111-1111-1111-111111111111@example.com:443" +
                "?security=tls&sni=example.com&type=tcp#main",
        )
        val out = XrayJsonBuilder.build(
            server,
            options = XrayJsonBuilder.BuildOptions(
                localDns = true,
                appInbounds = listOf(
                    XrayJsonBuilder.AppInbound(
                        lane.inboundTag, lane.xrayPort, "profile:mitm1",
                    ),
                ),
                customRuleOutbounds = mapOf("profile:mitm1" to mitmRaw),
            ),
        )
        val root = parse(out)
        val ins = inbounds(root)
        // Shared lane inbound, routeOnly sniffing (original IP
        // dest kept for the decrypt tunnel).
        val appIn = ins.first { tagOf(it) == lane.inboundTag }
        assertEquals(
            "true",
            appIn["sniffing"]!!.jsonObject["routeOnly"]!!.jsonPrimitive.content,
        )
        // Cloned tls-decrypt inbounds: unique ports (not the raw
        // 11666/11777), mycert.* CA on both.
        val decrypt = ins.filter {
            tagOf(it)?.contains("decrypt") == true
        }
        assertEquals(2, decrypt.size)
        val decryptPorts = decrypt.map {
            it["port"]!!.jsonPrimitive.content.toInt()
        }
        assertEquals(decryptPorts.distinct(), decryptPorts)
        assertFalse(decryptPorts.any { it == 11666 || it == 11777 })
        decrypt.forEach {
            assertTrue(it.toString().contains("mycert.crt"))
            assertTrue(it.toString().contains("mycert.key"))
            assertFalse(it.toString().contains("assets/mycert"))
        }
        // Lane outbounds: default is to-mitm remapped to the
        // cloned decrypt port, mux dropped (no single-connection
        // head-of-line block for the paired apps).
        val outs = outbounds(root)
        val laneOut = outs.first { tagOf(it) == "out-profile_mitm1" }
        assertFalse(laneOut.containsKey("mux"))
        assertTrue(
            laneOut.toString().contains(decryptPorts[0].toString()),
        )
        assertTrue(outs.any { tagOf(it) == "out-profile_mitm1/direct" })
        // Routing: adult first; MITM own DNS rule (port 53 ->
        // lane direct, never dns-out/DoH hijack); UDP/443
        // rejected fast; decrypt traffic -> lane direct; generic
        // lane fallback -> lane outbound.
        val allRules = rules(root)
        assertEquals("block", allRules[0]["outboundTag"]!!.jsonPrimitive.content)
        assertTrue(allRules.any {
            lane.inboundTag in inboundTags(it) &&
                it["port"]?.jsonPrimitive?.contentOrNull == "53" &&
                it["outboundTag"]?.jsonPrimitive?.contentOrNull ==
                "out-profile_mitm1/direct"
        })
        assertFalse(allRules.any {
            lane.inboundTag in inboundTags(it) &&
                it["outboundTag"]?.jsonPrimitive?.contentOrNull == "dns-out"
        })
        assertTrue(allRules.any {
            lane.inboundTag in inboundTags(it) &&
                it["network"]?.jsonPrimitive?.contentOrNull == "udp" &&
                it["port"]?.jsonPrimitive?.contentOrNull == "443" &&
                it["outboundTag"]?.jsonPrimitive?.contentOrNull ==
                "out-profile_mitm1/block"
        })
        assertTrue(allRules.any {
            decrypt.any { d -> tagOf(d) in inboundTags(it) } &&
                it["outboundTag"]?.jsonPrimitive?.contentOrNull ==
                "out-profile_mitm1/direct"
        })
        // Shared-inbound handshake policy is not the old 4s cap.
        val level8 = root["policy"]!!.jsonObject["levels"]!!.jsonObject["8"]!!
            .jsonObject
        assertEquals("30", level8["handshake"]!!.jsonPrimitive.content)
    }

    @Test fun mitmLaneOnRawMitmMainUniqueDecryptPorts() {
        val out = XrayJsonBuilder.normalizeRawJson(
            mitmRaw,
            options = XrayJsonBuilder.BuildOptions(
                appInbounds = listOf(
                    XrayJsonBuilder.AppInbound("app-in-mitm1", 24110, "profile:mitm1"),
                ),
                customRuleOutbounds = mapOf("profile:mitm1" to mitmRaw),
            ),
        )
        val root = parse(out)
        val ins = inbounds(root)
        // Main decrypt inbounds untouched at 11666/11777; lane
        // clones on different ports/tags.
        assertTrue(ins.any {
            tagOf(it) == "tls-decrypt-h11" &&
                it["port"]?.jsonPrimitive?.contentOrNull == "11666"
        })
        val laneDecrypt = ins.filter {
            tagOf(it)?.startsWith("out-profile_mitm1-decrypt-") == true
        }
        assertEquals(2, laneDecrypt.size)
        assertFalse(laneDecrypt.any {
            it["port"]?.jsonPrimitive?.contentOrNull in setOf("11666", "11777")
        })
        assertTrue(rules(root).any {
            "app-in-mitm1" in inboundTags(it) &&
                it["port"]?.jsonPrimitive?.contentOrNull == "53"
        })
        assertEquals(
            "block",
            rules(root)[0]["outboundTag"]!!.jsonPrimitive.content,
        )
    }

    @Test fun mitmCaAndRelayConcurrencyBounds() {
        // CA ensured on FrontCore too; one CA generation under
        // concurrent first connections; unique atomic temp.
        val frontCore = source("src/main/java/dev/cluvex/zedsecure/core/FrontCore.kt")
        assertTrue(frontCore.contains("ensureMitmCa(context, configJson)"))
        val mitmCa = source("src/main/java/dev/cluvex/zedsecure/core/MitmCa.kt")
        assertTrue(mitmCa.contains("private val caLock = Any()"))
        assertTrue(mitmCa.contains("synchronized(caLock)"))
        assertTrue(mitmCa.contains("Thread.currentThread().id"))
        // MHR MITM relay: bounded clients, idle timeout, overall
        // round-trip deadline (not per-attempt).
        val relay = source(
            "src/main/java/dev/cluvex/zedsecure/core/AppsScriptController.kt",
        )
        assertTrue(relay.contains("MAX_CLIENTS = 512"))
        assertTrue(relay.contains("CLIENT_IDLE_TIMEOUT_MS = 60_000"))
        assertTrue(relay.contains("client cap \$MAX_CLIENTS reached"))
        assertTrue(relay.contains("Overall deadline across redirect hops"))
        assertTrue(relay.contains("fronted relay deadline"))
    }
}

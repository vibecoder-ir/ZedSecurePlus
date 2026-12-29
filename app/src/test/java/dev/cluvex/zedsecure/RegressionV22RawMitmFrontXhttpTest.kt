package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.domain.config.ConfigParser
import dev.cluvex.zedsecure.domain.config.PerAppFront
import dev.cluvex.zedsecure.domain.config.Protocol
import dev.cluvex.zedsecure.domain.config.SecurityConfig
import dev.cluvex.zedsecure.domain.config.ServerConfig
import dev.cluvex.zedsecure.domain.config.SingBoxConfigs
import dev.cluvex.zedsecure.domain.config.TransportConfig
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
 * v22 addenda, exact A54 combo + XHTTP Reality:
 *
 * A) main=MITM raw, lanes Telegram=MASQUE, Instagram=Serverless
 * => browser (unassigned, default route) dead; lanes removed
 * => MITM works. The front must route default into the raw
 * main's injected inbound, keep the config's OWN DNS as the TUN
 * DNS (detour default, no hijack, no substituted 1.1.1.1), and
 * the raw main must pin main-inbound DNS/default routing so
 * flows its rules miss cannot fall to plain direct.
 *
 * B) XHTTP+Reality link did not connect vs PattNG: vision flow
 * was emitted on the XHTTP outbound, fingerprint/serverName/
 * xhttp host had no PattNG defaults.
 */
class RegressionV22RawMitmFrontXhttpTest {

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
        error("source not found: $relative")
    }

    // MITM main: own DNS 8.8.8.8, port-53 rule direct, TLS ->
    // to-mitm, decrypt -> direct, NO catch-all (missed flows
    // used to fall to the first outbound = plain direct).
    private val mitmMain = """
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
           {"tag":"block","protocol":"blackhole"},
           {"tag":"to-mitm","protocol":"socks",
            "settings":{"servers":[{"address":"127.0.0.1","port":11666}]}}],
         "dns":{"tag":"dns-module","servers":["8.8.8.8"]},
         "routing":{"rules":[
           {"type":"field","inboundTag":["mixed-in"],"port":"53","outboundTag":"direct"},
           {"type":"field","inboundTag":["tls-decrypt-h11"],"outboundTag":"direct"},
           {"type":"field","inboundTag":["mixed-in"],"protocol":["tls"],"outboundTag":"to-mitm"}]}}
    """.trimIndent()

    private val serverlessRaw = """
        {"remarks":"Serverless-v9",
         "inbounds":[{"tag":"mixed-in","listen":"127.0.0.1","port":10808,"protocol":"mixed"}],
         "outbounds":[
           {"tag":"direct","protocol":"freedom",
            "streamSettings":{"finalmask":{"tcp":[{"type":"fragment",
              "settings":{"packets":"tlshello","length":"10-20","delay":"10-20"}}]}}},
           {"tag":"block","protocol":"blackhole"}],
         "dns":{"tag":"dns-module","servers":["1.1.1.1"]},
         "routing":{"rules":[
           {"type":"field","protocol":["tls"],"outboundTag":"direct"}]}}
    """.trimIndent()

    private val masqueServer = ServerConfig(
        protocol = Protocol.MASQUE,
        remark = "masque-lane",
        address = "203.0.113.20",
        port = 443,
        username = "user",
        userId = "pass",
        transport = TransportConfig(
            network = "masque", host = "masque.example.com", path = "/masque",
        ),
        tls = SecurityConfig(security = "tls", sni = "masque.example.com"),
    )

    private fun inbounds(root: JsonObject) =
        root["inbounds"]!!.jsonArray.map { it.jsonObject }

    private fun outbounds(root: JsonObject) =
        root["outbounds"]!!.jsonArray.map { it.jsonObject }

    private fun rules(root: JsonObject) =
        root["routing"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }

    private fun tagOf(o: JsonObject) = o["tag"]?.jsonPrimitive?.contentOrNull

    private fun inboundTags(rule: JsonObject): List<String> =
        (rule["inboundTag"] as? JsonArray)
            ?.mapNotNull { it.jsonPrimitive.contentOrNull }.orEmpty()

    @Test fun mitmMainMasqueServerlessLanesBrowserDefaultAndOwnDns() {
        val lanes = PerAppFront.lanes(
            mapOf(
                "org.telegram.messenger" to "masque1",
                "com.instagram.android" to "serverless1",
            ),
            serverlessProfileIds = setOf("serverless1"),
            rawInjectedProfileIds = setOf("serverless1"),
        )
        val telegram = lanes.first { it.profileId == "masque1" }
        val instagram = lanes.first { it.profileId == "serverless1" }

        val out = XrayJsonBuilder.normalizeRawJson(
            mitmMain,
            options = XrayJsonBuilder.BuildOptions(
                appInbounds = lanes.map {
                    XrayJsonBuilder.AppInbound(
                        it.inboundTag, it.xrayPort, "profile:${it.profileId}",
                    )
                },
                ruleOutbounds = mapOf("profile:masque1" to masqueServer),
                customRuleOutbounds = mapOf("profile:serverless1" to serverlessRaw),
            ),
        )
        val root = parse(out)
        val ins = inbounds(root)
        // Default inbound = raw main mixed-in at the front's
        // default port; decrypt inbound untouched; lane inbounds
        // at exactly the ports the front dials.
        assertTrue(ins.any {
            tagOf(it) == "mixed-in" &&
                it["port"]?.jsonPrimitive?.contentOrNull == "10808"
        })
        assertTrue(ins.any {
            tagOf(it) == "tls-decrypt-h11" &&
                it["port"]?.jsonPrimitive?.contentOrNull == "11666" &&
                it.toString().contains("mycert.crt")
        })
        lanes.forEach { lane ->
            assertTrue(ins.any {
                tagOf(it) == lane.inboundTag &&
                    it["port"]?.jsonPrimitive?.contentOrNull == lane.xrayPort.toString()
            })
        }
        // Lane outbounds really built: MASQUE + lifted Serverless.
        val outs = outbounds(root)
        assertTrue(outs.any {
            tagOf(it) == "out-profile_masque1" &&
                it["protocol"]?.jsonPrimitive?.contentOrNull == "masque"
        })
        assertTrue(outs.any {
            tagOf(it) == "out-profile_serverless1" &&
                it["protocol"]?.jsonPrimitive?.contentOrNull == "freedom" &&
                it.toString().contains("finalmask")
        })
        val allRules = rules(root)
        // Adult first, lane rules scoped to lane inbounds only.
        assertEquals("block", allRules[0]["outboundTag"]!!.jsonPrimitive.content)
        assertTrue(allRules.any {
            telegram.inboundTag in inboundTags(it) &&
                it["outboundTag"]?.jsonPrimitive?.contentOrNull == "out-profile_masque1"
        })
        assertTrue(allRules.any {
            instagram.inboundTag in inboundTags(it) &&
                it["outboundTag"]?.jsonPrimitive?.contentOrNull == "out-profile_serverless1"
        })
        // Own DNS, no hijack: main port-53 -> direct (raw rule),
        // no dns-out rule anywhere, no Cloudflare DoH anywhere.
        assertTrue(allRules.any {
            "mixed-in" in inboundTags(it) &&
                it["port"]?.jsonPrimitive?.contentOrNull == "53" &&
                it["outboundTag"]?.jsonPrimitive?.contentOrNull == "direct"
        })
        assertFalse(allRules.any {
            it["outboundTag"]?.jsonPrimitive?.contentOrNull == "dns-out"
        })
        assertFalse(out.contains("cloudflare-dns.com"))
        assertEquals(
            "8.8.8.8",
            root["dns"]!!.jsonObject["servers"]!!.jsonArray[0]
                .jsonPrimitive.content,
        )
        // Default fallback: last rule claims main-inbound flows
        // the raw routing missed for to-mitm, never plain direct
        // first-outbound fallback.
        val last = allRules.last()
        assertEquals(listOf("mixed-in"), inboundTags(last))
        assertEquals("to-mitm", last["outboundTag"]!!.jsonPrimitive.content)

        // Front: final = default -> raw main inbound port,
        // package rules to lanes, TUN DNS = config's own 8.8.8.8
        // detouring default, no hijack-dns, no DoH. guardForDevice
        // (hijack off) must preserve the own DNS, not 1.1.1.1.
        val front = PerAppFront.build(
            lanes, defaultXrayPort = 10808, auth = null,
            dnsServers = listOf("8.8.8.8"),
        )
        val guarded = SingBoxConfigs.guardForDevice(front, hijackDns = false)
        val frontRoot = parse(guarded)
        val route = frontRoot["route"]!!.jsonObject
        assertEquals(
            PerAppFront.DEFAULT_TAG,
            route["final"]!!.jsonPrimitive.content,
        )
        val frontOuts = frontRoot["outbounds"]!!.jsonArray.map { it.jsonObject }
        assertTrue(frontOuts.any {
            tagOf(it) == PerAppFront.DEFAULT_TAG &&
                it["server_port"]?.jsonPrimitive?.contentOrNull == "10808"
        })
        assertTrue(frontOuts.any {
            tagOf(it) == telegram.outboundTag &&
                it["server_port"]?.jsonPrimitive?.contentOrNull ==
                telegram.xrayPort.toString()
        })
        val dnsServers = frontRoot["dns"]!!.jsonObject["servers"]!!
            .jsonArray.map { it.jsonObject }
        assertEquals(1, dnsServers.size)
        assertEquals("8.8.8.8", dnsServers[0]["server"]!!.jsonPrimitive.content)
        assertEquals(
            PerAppFront.DEFAULT_TAG,
            dnsServers[0]["detour"]!!.jsonPrimitive.content,
        )
        assertFalse(guarded.contains("hijack-dns"))
        assertFalse(guarded.contains("cloudflare-dns.com"))
        assertFalse(guarded.contains("\"1.1.1.1\""))

        // Service wiring: own DNS extracted + passed, front
        // started with hijack off.
        val service = source(
            "src/main/java/dev/cluvex/zedsecure/core/ZedVpnService.kt",
        )
        assertTrue(service.contains("ownPlainDnsServers(configJson)"))
        assertTrue(service.contains("dnsServers = ownDns"))
        assertTrue(service.contains("raw main own DNS kept in front"))
        assertTrue(service.contains("engine.start(frontJson, hijackDns = false)"))
    }

    @Test fun mitmMainWithoutDnsRuleGetsOwnDnsGuardNotHijack() {
        val noDnsRule = mitmMain.replace(
            """{"type":"field","inboundTag":["mixed-in"],"port":"53","outboundTag":"direct"},""",
            "",
        )
        val lanes = PerAppFront.lanes(
            mapOf("org.telegram.messenger" to "masque1"),
        )
        val out = XrayJsonBuilder.normalizeRawJson(
            noDnsRule,
            options = XrayJsonBuilder.BuildOptions(
                appInbounds = lanes.map {
                    XrayJsonBuilder.AppInbound(
                        it.inboundTag, it.xrayPort, "profile:${it.profileId}",
                    )
                },
                ruleOutbounds = mapOf("profile:masque1" to masqueServer),
            ),
        )
        val allRules = rules(parse(out))
        assertTrue(allRules.any {
            "mixed-in" in inboundTags(it) &&
                it["port"]?.jsonPrimitive?.contentOrNull == "53" &&
                it["outboundTag"]?.jsonPrimitive?.contentOrNull == "direct"
        })
        assertFalse(allRules.any {
            it["outboundTag"]?.jsonPrimitive?.contentOrNull == "dns-out"
        })
    }

    // ---- XHTTP + Reality -----------------------------------------

    private fun proxyOutbound(link: String): JsonObject {
        val root = parse(XrayJsonBuilder.build(ConfigParser.parse(link)))
        return outbounds(root).first { tagOf(it) == "proxy" }
    }

    @Test fun xhttpRealityPattngShapeDefaults() {
        // Panel-style link: vision flow + xhttp, no fp, no host,
        // no spx. PattNG shape must come out.
        val proxy = proxyOutbound(
            "vless://11111111-1111-1111-1111-111111111111@203.0.113.10:443" +
                "?encryption=none&security=reality&type=xhttp&path=%2Fxh" +
                "&mode=stream-one&sni=www.microsoft.com" +
                "&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=ab12" +
                "&flow=xtls-rprx-vision#xh-reality",
        )
        val settings = proxy["settings"]!!.jsonObject
        assertFalse("vision flow on xhttp", settings.containsKey("flow"))
        val stream = proxy["streamSettings"]!!.jsonObject
        assertEquals("xhttp", stream["network"]!!.jsonPrimitive.content)
        assertEquals("reality", stream["security"]!!.jsonPrimitive.content)
        val xhttp = stream["xhttpSettings"]!!.jsonObject
        assertEquals("/xh", xhttp["path"]!!.jsonPrimitive.content)
        assertEquals("www.microsoft.com", xhttp["host"]!!.jsonPrimitive.content)
        assertEquals("stream-one", xhttp["mode"]!!.jsonPrimitive.content)
        val reality = stream["realitySettings"]!!.jsonObject
        assertEquals(
            "www.microsoft.com",
            reality["serverName"]!!.jsonPrimitive.content,
        )
        assertEquals("chrome", reality["fingerprint"]!!.jsonPrimitive.content)
        assertEquals(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            reality["publicKey"]!!.jsonPrimitive.content,
        )
        assertEquals("ab12", reality["shortId"]!!.jsonPrimitive.content)
        assertEquals("/", reality["spiderX"]!!.jsonPrimitive.content)
    }

    @Test fun xhttpRealityExplicitFieldsPreservedTcpVisionKept() {
        val proxy = proxyOutbound(
            "vless://11111111-1111-1111-1111-111111111111@example.com:443" +
                "?encryption=none&security=reality&type=xhttp&path=xh" +
                "&mode=packet-up&host=cdn.example.com&sni=www.apple.com" +
                "&fp=firefox&pbk=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB" +
                "&sid=cd34&spx=%2Fabc#xh-explicit",
        )
        val stream = proxy["streamSettings"]!!.jsonObject
        val xhttp = stream["xhttpSettings"]!!.jsonObject
        assertEquals("/xh", xhttp["path"]!!.jsonPrimitive.content)
        assertEquals("cdn.example.com", xhttp["host"]!!.jsonPrimitive.content)
        assertEquals("packet-up", xhttp["mode"]!!.jsonPrimitive.content)
        val reality = stream["realitySettings"]!!.jsonObject
        assertEquals("www.apple.com", reality["serverName"]!!.jsonPrimitive.content)
        assertEquals("firefox", reality["fingerprint"]!!.jsonPrimitive.content)
        assertEquals("/abc", reality["spiderX"]!!.jsonPrimitive.content)

        // TCP Reality keeps vision flow exactly as before.
        val tcp = proxyOutbound(
            "vless://11111111-1111-1111-1111-111111111111@example.com:443" +
                "?encryption=none&security=reality&type=tcp&sni=www.apple.com" +
                "&fp=chrome&pbk=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB" +
                "&sid=cd34&flow=xtls-rprx-vision#tcp-reality",
        )
        assertEquals(
            "xtls-rprx-vision",
            tcp["settings"]!!.jsonObject["flow"]!!.jsonPrimitive.content,
        )
        assertFalse(
            tcp["streamSettings"]!!.jsonObject.containsKey("xhttpSettings"),
        )
    }
}

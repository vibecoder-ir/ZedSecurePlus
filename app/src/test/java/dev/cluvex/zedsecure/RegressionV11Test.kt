package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.data.assets.GeoAssets
import dev.cluvex.zedsecure.domain.config.AdultBlock
import dev.cluvex.zedsecure.domain.config.AetherLink
import dev.cluvex.zedsecure.domain.config.ConfigParser
import dev.cluvex.zedsecure.domain.config.LocalProxyAuth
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

/** v10 A54 verdict: Serverless main + per-app assignments refused to
 *  start, asset imports rejected, picker missing custom/search. */
class RegressionV11Test {

    private fun parse(json: String): JsonObject =
        Json.parseToJsonElement(json).jsonObject

    @Test
    fun rawServerlessMainWithTwoLanes() {
        val raw = """
        {"inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":10808,
                      "settings":{"auth":"noauth","udp":true}}],
         "outbounds":[
           {"tag":"proxy","protocol":"freedom","settings":{"domainStrategy":"AsIs"},
            "streamSettings":{"finalmask":{"tcp":[{"type":"merge"}]}}},
           {"tag":"tls-repack-dns","protocol":"freedom"},
           {"tag":"direct","protocol":"freedom"}],
         "dns":{"tag":"dns-module","servers":[{"address":"https://dns.google/dns-query","port":53}]},
         "routing":{"domainStrategy":"AsIs","rules":[
           {"type":"field","inboundTag":"dns-module","outboundTag":"tls-repack-dns"},
           {"type":"field","port":"443","outboundTag":"proxy"}]}}
        """.trimIndent()
        val laneA = ConfigParser.parse(
            "vless://11111111-1111-1111-1111-111111111111@example.com:443" +
                "?security=tls&sni=example.com&type=ws&path=%2Fws#laneA",
        )
        val out = XrayJsonBuilder.normalizeRawJson(
            raw,
            options = XrayJsonBuilder.BuildOptions(
                appInbounds = listOf(
                    XrayJsonBuilder.AppInbound("app-in-a", 24101, "profile:a"),
                    XrayJsonBuilder.AppInbound("app-in-b", 24102, "profile:b"),
                ),
                ruleOutbounds = mapOf("profile:a" to laneA),
                laneSocksOutbounds = mapOf(
                    "profile:b" to XrayJsonBuilder.LaneSocks(10900),
                ),
            ),
        )
        val root = parse(out)
        val inbounds = root["inbounds"]!!.jsonArray.map { it.jsonObject }
        assertTrue(inbounds.any { it["tag"]?.jsonPrimitive?.contentOrNull == "app-in-a" })
        assertTrue(inbounds.any { it["tag"]?.jsonPrimitive?.contentOrNull == "app-in-b" })
        val outbounds = root["outbounds"]!!.jsonArray.map { it.jsonObject }
        // Raw main outbounds preserved, lane outbounds injected.
        assertTrue(outbounds.any { it["tag"]?.jsonPrimitive?.contentOrNull == "proxy" })
        assertTrue(outbounds.any { it["tag"]?.jsonPrimitive?.contentOrNull == "out-profile_a" })
        val laneB = outbounds.first {
            it["tag"]?.jsonPrimitive?.contentOrNull == "out-profile_b"
        }
        assertEquals("socks", laneB["protocol"]!!.jsonPrimitive.content)
        assertEquals(10900, laneB["settings"]!!.jsonObject["port"]!!.jsonPrimitive.content.toInt())

        val rules = (root["routing"]!!.jsonObject["rules"] as JsonArray)
            .map { it.jsonObject }
        // Adult first, then lane rules, then the config's own rules.
        assertEquals(
            AdultBlock.XRAY_BLOCK_TAG,
            rules[0]["outboundTag"]!!.jsonPrimitive.content,
        )
        fun ruleIdx(inbound: String, outbound: String) = rules.indexOfFirst {
            (it["inboundTag"] as? JsonArray)
                ?.any { t -> t.jsonPrimitive.content == inbound } == true &&
                it["outboundTag"]?.jsonPrimitive?.contentOrNull == outbound
        }
        assertTrue(ruleIdx("app-in-a", "out-profile_a") in 1 until rules.size)
        assertTrue(ruleIdx("app-in-b", "out-profile_b") in 1 until rules.size)
        // Own DNS rule (string inboundTag form) and own dns block
        // preserved verbatim (v14: no family injection into
        // Serverless — it killed DNS EOF on the A54).
        assertTrue(rules.any {
            it["outboundTag"]?.jsonPrimitive?.contentOrNull == "tls-repack-dns"
        })
        assertFalse(outbounds.any {
            it["tag"]?.jsonPrimitive?.contentOrNull == "zed-family-dns-out"
        })
        val dnsServers = root["dns"]!!.jsonObject["servers"]!!.jsonArray
            .map { it.jsonObject }
        assertEquals("https://dns.google/dns-query",
            dnsServers[0]["address"]!!.jsonPrimitive.content)
        assertEquals(53, dnsServers[0]["port"]!!.jsonPrimitive.content.toInt())
        // Port-53 hijack scoped to app inbounds, never dns-module.
        val hijack = rules.first {
            it["port"]?.jsonPrimitive?.contentOrNull == "53" &&
                (it["inboundTag"] as? JsonArray)
                    ?.any { t -> t.jsonPrimitive.content == "socks-in" } == true
        }
        assertFalse(
            (hijack["inboundTag"] as JsonArray)
                .any { it.jsonPrimitive.content == "dns-module" },
        )
    }

    @Test
    fun assetNamesAcceptAnyPickedFile() {
        assertEquals("geo (1)+v2.dat", GeoAssets.sanitizeCustomName("geo (1)+v2.dat"))
        assertEquals("my[file]@x#1.dat", GeoAssets.sanitizeCustomName("my[file]@x#1.dat"))
        assertEquals("rules.txt.dat", GeoAssets.sanitizeCustomName("rules.txt"))
        assertEquals("noext.dat", GeoAssets.sanitizeCustomName("noext"))
        assertEquals("a.dat", GeoAssets.sanitizeCustomName("../../a.dat"))
        assertEquals(
            "فایل (۲).dat",
            GeoAssets.suggestedCustomName("فایل (۲).dat", emptySet()),
        )
    }

    @Test
    fun aetherLinkAliasesRoundTrip() {
        val (_, profile) = AetherLink.parse(
            "aether://?protocol=masque&fm=%7B%22tcp%22%3A%5B%5D%7D" +
                "&dialMode=oob.0&tut=5000&cdn_ips=1.2.3.4&cdn_sni=x.example#t",
        )!!
        assertTrue(profile.finalMask.contains("tcp"))
        assertEquals("oob.0", profile.exitDialMode)
        assertEquals(5000, profile.tcpUserTimeout)
        assertEquals("1.2.3.4", profile.psiphonCdnIps)
        val built = AetherLink.build("t", profile)
        assertTrue(built.contains("fm="))
        assertTrue(built.contains("dialMode="))
        assertTrue(built.contains("tut=5000"))
    }

    @Test
    fun shuffleFingerprintPassesThrough() {
        val server = ConfigParser.parse(
            "vless://11111111-1111-1111-1111-111111111111@example.com:443" +
                "?security=tls&sni=example.com&fp=chrome-shuffle&type=tcp#s",
        )
        val out = XrayJsonBuilder.build(server)
        assertTrue(out.contains("chrome-shuffle"))
    }

    @Test
    fun secureXrayLeavesImportedInternalInboundAlone() {
        val raw = """
        {"inbounds":[
          {"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":10808,
           "settings":{"auth":"noauth"}},
          {"tag":"internal","protocol":"socks","listen":"127.0.0.1","port":18080,
           "settings":{"auth":"noauth"}}],
         "outbounds":[{"tag":"proxy","protocol":"freedom"}]}
        """.trimIndent()
        val out = LocalProxyAuth.secureXray(
            raw, LocalProxyAuth.Credentials("u1", "p1"), port = 10808,
        )
        val inbounds = parse(out)["inbounds"]!!.jsonArray.map { it.jsonObject }
        val main = inbounds.first { it["tag"]?.jsonPrimitive?.contentOrNull == "socks-in" }
        assertEquals(
            "password",
            main["settings"]!!.jsonObject["auth"]!!.jsonPrimitive.content,
        )
        val internal = inbounds.first {
            it["tag"]?.jsonPrimitive?.contentOrNull == "internal"
        }
        assertEquals(
            "noauth",
            internal["settings"]!!.jsonObject["auth"]!!.jsonPrimitive.content,
        )
    }
}

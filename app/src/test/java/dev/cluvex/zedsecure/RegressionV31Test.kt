package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.domain.config.CustomConfig
import dev.cluvex.zedsecure.domain.config.NetMergeConfig
import dev.cluvex.zedsecure.domain.config.PerAppFront
import dev.cluvex.zedsecure.domain.config.SingBoxConfigs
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
 * v31, two fixes in one build.
 *
 * Fix 1 (A54 v30 log): TCP lane DNS to 1.1.1.1:53 still returned
 * poisoned 10.10.34.36 for youtubei/redirector while
 * suggestqueries got real IPs. Plain DNS is plaintext on either
 * transport and the Serverless lane outbound is masked freedom
 * (direct egress; finalmask only fragments TLS ClientHellos).
 * Pure Serverless lane DNS is now DoH (https/443) detouring
 * through the lane — the flow Serverless-as-main already uses.
 * MITM lanes keep tcp; plain lanes keep udp.
 *
 * Fix 2: NetMerge steers direct traffic too (standalone
 * net-merge merges everything; domestic speedtest used one
 * network because direct was never steered). Private/LAN stays
 * on the unmerged direct. NetMerge off = byte-identical.
 */
class RegressionV31Test {

    private fun parse(json: String): JsonObject =
        Json.parseToJsonElement(json).jsonObject

    private fun laneDns(front: JsonObject, profileId: String): JsonObject =
        front["dns"]!!.jsonObject["servers"]!!.jsonArray
            .map { it.jsonObject }
            .first {
                it["tag"]?.jsonPrimitive?.contentOrNull ==
                    PerAppFront.laneDnsTag(profileId)
            }

    private val lanes = PerAppFront.lanes(
        mapOf(
            "com.google.android.youtube" to "yt",
            "com.example.mitm" to "mitm",
            "com.example.plain" to "p1",
        ),
        serverlessProfileIds = setOf("yt", "mitm"),
        rawInjectedProfileIds = setOf("yt", "mitm"),
        pureServerlessProfileIds = setOf("yt"),
        dohByProfileId = mapOf("yt" to ("dns.google" to "8.8.8.8")),
    )

    @Test fun pureServerlessLaneDnsIsDohThroughLane() {
        val front = parse(
            PerAppFront.build(lanes, defaultXrayPort = 10808, auth = null),
        )
        val yt = laneDns(front, "yt")
        assertEquals("https", yt["type"]!!.jsonPrimitive.content)
        assertEquals("8.8.8.8", yt["server"]!!.jsonPrimitive.content)
        assertEquals(
            "443",
            yt["server_port"]!!.jsonPrimitive.content,
        )
        assertEquals(
            "dns.google",
            yt["tls"]!!.jsonObject["server_name"]!!.jsonPrimitive.content,
        )
        assertEquals("app-yt", yt["detour"]!!.jsonPrimitive.content)
        // MITM lane unchanged (tcp), plain lane unchanged (udp).
        assertEquals("tcp", laneDns(front, "mitm")["type"]!!.jsonPrimitive.content)
        assertEquals("udp", laneDns(front, "p1")["type"]!!.jsonPrimitive.content)
        // Guard pass must keep the https lane server (v31 trap:
        // it used to keep only udp/tcp and strand the DNS rule).
        val guarded = parse(
            SingBoxConfigs.guardForDevice(
                PerAppFront.build(lanes, defaultXrayPort = 10808, auth = null),
                hijackDns = false,
            ),
        )
        assertEquals("https", laneDns(guarded, "yt")["type"]!!.jsonPrimitive.content)
        assertEquals("app-yt", laneDns(guarded, "yt")["detour"]!!.jsonPrimitive.content)
    }

    @Test fun mergeIntoSingBoxMainPureServerlessLaneDnsIsDoh() {
        val main = """
            {"inbounds":[{"type":"tun","tag":"tun-in"}],
             "dns":{"servers":[{"type":"udp","tag":"plain","server":"9.9.9.9"}],
                    "final":"plain"},
             "outbounds":[{"type":"direct","tag":"direct"}],
             "route":{"rules":[{"action":"sniff"}],"final":"direct"}}
        """.trimIndent()
        val merged = parse(
            PerAppFront.mergeIntoSingBoxMain(main, lanes, auth = null),
        )
        assertEquals("https", laneDns(merged, "yt")["type"]!!.jsonPrimitive.content)
        assertEquals("tcp", laneDns(merged, "mitm")["type"]!!.jsonPrimitive.content)
        assertEquals("udp", laneDns(merged, "p1")["type"]!!.jsonPrimitive.content)
    }

    @Test fun dohResolverExtractsOwnConfigResolver() {
        val raw = """
            {"dns":{"servers":["https://dns.google/dns-query","1.1.1.1"]},
             "outbounds":[{"tag":"direct","protocol":"freedom"}]}
        """.trimIndent()
        assertEquals("dns.google" to "8.8.8.8", CustomConfig.dohResolver(raw))
        assertEquals(
            null,
            CustomConfig.dohResolver(
                """{"dns":{"servers":["1.1.1.1"]},"outbounds":[]}""",
            ),
        )
    }

    private val xray = """
        {"outbounds":[
          {"tag":"proxy","protocol":"vless",
           "settings":{"address":"example.com","port":443}},
          {"tag":"direct","protocol":"freedom","settings":{}},
          {"tag":"block","protocol":"blackhole","settings":{}}
        ],
         "routing":{"rules":[
           {"type":"field","domain":["geosite:category-porn"],"outboundTag":"block"},
           {"type":"field","ip":["geoip:private"],"outboundTag":"direct"},
           {"type":"field","domain":["geosite:ir"],"outboundTag":"direct"}
         ]}}
    """.trimIndent()

    @Test fun netMergeOffIsByteIdentical() {
        assertEquals(xray, NetMergeConfig.applyXray(xray, 0).json)
    }

    @Test fun netMergeSteersDirectExceptPrivate() {
        val result = NetMergeConfig.applyXray(xray, 18080)
        assertTrue(result.wired)
        assertTrue(result.applied.contains(NetMergeConfig.DIRECT_TAG))
        val out = parse(result.json)
        val rules = out["routing"]!!.jsonObject["rules"]!!.jsonArray
            .map { it.jsonObject }
        // Adult block still first.
        assertEquals(
            "block",
            rules.first()["outboundTag"]!!.jsonPrimitive.content,
        )
        // Domestic rule moved to the steered clone; private rule
        // and the inserted private-CIDR rule stay direct.
        val ir = rules.first {
            it["domain"]?.jsonArray?.any { d ->
                d.jsonPrimitive.content == "geosite:ir"
            } == true
        }
        assertEquals(
            NetMergeConfig.DIRECT_TAG,
            ir["outboundTag"]!!.jsonPrimitive.content,
        )
        assertTrue(
            rules.any {
                it["outboundTag"]?.jsonPrimitive?.contentOrNull == "direct" &&
                    it["ip"]?.jsonArray?.any { ip ->
                        ip.jsonPrimitive.content == "192.168.0.0/16"
                    } == true
            },
        )
        // Clone dials through the balancer; original direct kept.
        val outbounds = out["outbounds"]!!.jsonArray.map { it.jsonObject }
        val clone = outbounds.first {
            it["tag"]?.jsonPrimitive?.contentOrNull == NetMergeConfig.DIRECT_TAG
        }
        assertTrue(clone.toString().contains("\"dialerProxy\":\"zed-netmerge\""))
        assertTrue(
            outbounds.any {
                it["tag"]?.jsonPrimitive?.contentOrNull == "direct"
            },
        )
        // Re-apply: no duplicate clone/private rule pile-up.
        val twice = NetMergeConfig.applyXray(result.json, 19090)
        assertEquals(
            1,
            twice.json.split("\"tag\":\"${NetMergeConfig.DIRECT_TAG}\"").size - 1,
        )
        assertEquals(
            1,
            twice.json.split("192.168.0.0/16").size - 1,
        )
        assertFalse(twice.json.contains("\"port\":18080"))
    }

    @Test fun netMergeSingBoxSteersDirectExceptPrivate() {
        val singBox = """
            {"outbounds":[
              {"type":"vless","tag":"proxy","server":"example.com","server_port":443},
              {"type":"direct","tag":"direct"},
              {"type":"block","tag":"block"}
            ],
             "route":{"rules":[
               {"action":"sniff"},
               {"ip_is_private":true,"action":"route","outbound":"direct"},
               {"domain_suffix":[".ir"],"action":"route","outbound":"direct"}
             ],"final":"proxy"}}
        """.trimIndent()
        assertEquals(singBox, NetMergeConfig.applySingBox(singBox, 0).json)
        val result = NetMergeConfig.applySingBox(singBox, 18080)
        assertTrue(result.applied.contains(NetMergeConfig.DIRECT_TAG))
        val out = parse(result.json)
        val rules = out["route"]!!.jsonObject["rules"]!!.jsonArray
            .map { it.jsonObject }
        val ir = rules.first { it["domain_suffix"] != null }
        assertEquals(
            NetMergeConfig.DIRECT_TAG,
            ir["outbound"]!!.jsonPrimitive.content,
        )
        val priv = rules.first {
            it["ip_is_private"]?.jsonPrimitive?.contentOrNull == "true"
        }
        assertEquals("direct", priv["outbound"]!!.jsonPrimitive.content)
        assertTrue(
            rules.any {
                it["outbound"]?.jsonPrimitive?.contentOrNull == "direct" &&
                    it["ip_cidr"]?.jsonArray?.any { ip ->
                        ip.jsonPrimitive.content == "192.168.0.0/16"
                    } == true
            },
        )
    }
}

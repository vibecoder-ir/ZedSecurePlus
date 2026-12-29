package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.domain.config.PerAppFront
import dev.cluvex.zedsecure.domain.config.SingBoxConfigs
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * v30 (A54 v29 log, 2026-12-29): YouTube peered to a Serverless
 * lane routed into the lane fine, but lane DNS went plain UDP
 * 1.1.1.1:53 and youtubei/ytimg/s.youtube resolved poisoned
 * (10.10.34.36) while googlevideo got real IPs. UDP/53 through
 * the TCP-only Serverless freedom outbound leaves direct and is
 * poisoned — under EVERY main, not just MHR (v29 made it TCP
 * only under MHR in build(), and never in mergeIntoSingBoxMain).
 * Fix: Serverless lane DNS type is "tcp" always, in both paths.
 * Non-serverless lanes keep UDP exactly as before.
 */
class RegressionV30Test {

    private fun parse(json: String): JsonObject =
        Json.parseToJsonElement(json).jsonObject

    private fun laneDnsType(front: JsonObject, profileId: String): String =
        front["dns"]!!.jsonObject["servers"]!!.jsonArray
            .map { it.jsonObject }
            .first {
                it["tag"]?.jsonPrimitive?.contentOrNull ==
                    PerAppFront.laneDnsTag(profileId)
            }["type"]!!.jsonPrimitive.content

    private val lanes = PerAppFront.lanes(
        mapOf(
            "com.google.android.youtube" to "yt",
            "com.example.plain" to "p1",
        ),
        serverlessProfileIds = setOf("yt"),
        rawInjectedProfileIds = setOf("yt"),
    )

    @Test fun buildServerlessLaneDnsTcpUnderNonMhrMain() {
        // No MHR front: the exact v29 failure shape (another
        // config, or Serverless itself, as main).
        val front = parse(
            PerAppFront.build(lanes, defaultXrayPort = 10808, auth = null),
        )
        assertEquals("tcp", laneDnsType(front, "yt"))
        assertEquals("udp", laneDnsType(front, "p1"))
        // MHR main stays TCP too (v29 behavior preserved).
        val mhrFront = parse(
            PerAppFront.build(
                lanes, defaultXrayPort = 10808, auth = null,
                mhr = PerAppFront.MhrFront(),
            ),
        )
        assertEquals("tcp", laneDnsType(mhrFront, "yt"))
        assertEquals("udp", laneDnsType(mhrFront, "p1"))
        // Guard pass keeps the lane DNS server + its TCP type.
        val guarded = parse(
            SingBoxConfigs.guardForDevice(
                PerAppFront.build(lanes, defaultXrayPort = 10808, auth = null),
                hijackDns = false,
            ),
        )
        assertEquals("tcp", laneDnsType(guarded, "yt"))
        assertEquals("udp", laneDnsType(guarded, "p1"))
    }

    @Test fun mergeIntoSingBoxMainServerlessLaneDnsTcp() {
        val main = """
            {"inbounds":[{"type":"tun","tag":"tun-in"},
                         {"type":"mixed","tag":"zed-local","listen":"127.0.0.1","listen_port":10808}],
             "dns":{"servers":[{"type":"udp","tag":"plain","server":"8.8.8.8"}],
                    "final":"plain"},
             "outbounds":[{"type":"direct","tag":"direct"}],
             "route":{"rules":[{"action":"sniff"},
                               {"protocol":"dns","action":"hijack-dns"}],
                      "final":"direct"}}
        """.trimIndent()
        val merged = parse(
            PerAppFront.mergeIntoSingBoxMain(main, lanes, auth = null),
        )
        assertEquals("tcp", laneDnsType(merged, "yt"))
        assertEquals("udp", laneDnsType(merged, "p1"))
        // Serverless lane still resolves at 1.1.1.1 through its
        // lane; the plain lane keeps the main resolver (v29).
        val servers = merged["dns"]!!.jsonObject["servers"]!!.jsonArray
            .map { it.jsonObject }
        fun serverOf(profileId: String) = servers.first {
            it["tag"]?.jsonPrimitive?.contentOrNull ==
                PerAppFront.laneDnsTag(profileId)
        }["server"]!!.jsonPrimitive.content
        assertEquals("1.1.1.1", serverOf("yt"))
        assertEquals("8.8.8.8", serverOf("p1"))
    }
}

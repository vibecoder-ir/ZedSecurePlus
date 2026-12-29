package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.domain.config.PerAppFront
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertTrue
import org.junit.Test

/** v23.2: main=server, YouTube lane=Serverless. Log: QUIC packet
 * flows sniffed youtubei/ytimg/googlevideo routed into the TCP-only
 * serverless lane and AAAA handed back; app never loads. Front must
 * reject UDP/443 for serverless-lane packages (TCP fallback) and
 * resolve ipv4_only. */
class RegressionV232ServerlessLaneQuicTest {
    @Test fun serverlessLaneRejectsQuicAndIpv4Only() {
        val lanes = PerAppFront.lanes(
            mapOf("com.google.android.youtube" to "yt"),
            serverlessProfileIds = setOf("yt"),
            rawInjectedProfileIds = setOf("yt"),
        )
        val json = PerAppFront.build(lanes, defaultXrayPort = 10808, auth = null)
        val root = Json.parseToJsonElement(json).jsonObject
        assertTrue(root["dns"]!!.jsonObject["strategy"]!!.jsonPrimitive.content == "ipv4_only")
        val rules = root["route"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        val quic = rules.indexOfFirst {
            it["network"]?.jsonPrimitive?.content == "udp" &&
                it["port"]?.jsonPrimitive?.content == "443" &&
                it["action"]?.jsonPrimitive?.content == "reject"
        }
        val lane = rules.indexOfFirst { it["outbound"]?.jsonPrimitive?.content == "app-yt" }
        assertTrue(quic >= 0 && lane > quic)
    }
}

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
 * v34 (A54 v33 log): per-app front failed in every combo with
 * "duplicate DNS server tag: dns-lane-<lane>". The pure
 * Serverless lane's FakeIP server was kept twice by
 * SingBoxConfigs.applyAdultBlock — once as a lane DNS server,
 * once in the generic fakeip collection. Exactly one
 * dns-lane server per lane, and all front DNS tags unique,
 * on both assemble paths.
 */
class RegressionV34Test {

    private fun parse(json: String): JsonObject =
        Json.parseToJsonElement(json).jsonObject

    private fun dnsTags(front: JsonObject): List<String> =
        front["dns"]!!.jsonObject["servers"]!!.jsonArray
            .map { it.jsonObject["tag"]!!.jsonPrimitive.content }

    private fun assertUniqueLaneDns(front: JsonObject) {
        val tags = dnsTags(front)
        assertEquals(tags.size, tags.toSet().size)
        val yt = front["dns"]!!.jsonObject["servers"]!!.jsonArray
            .map { it.jsonObject }
            .filter {
                it["tag"]?.jsonPrimitive?.contentOrNull ==
                    PerAppFront.laneDnsTag("yt")
            }
        assertEquals(1, yt.size)
        assertEquals("fakeip", yt.single()["type"]!!.jsonPrimitive.content)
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
    )

    @Test fun buildPathDnsTagsUniqueAfterGuard() {
        val guarded = parse(
            SingBoxConfigs.guardForDevice(
                PerAppFront.build(lanes, defaultXrayPort = 10808, auth = null),
                hijackDns = false,
            ),
        )
        assertUniqueLaneDns(guarded)
    }

    @Test fun mergePathDnsTagsUniqueAfterGuard() {
        val main = """
            {"inbounds":[{"type":"tun","tag":"tun-in"}],
             "dns":{"servers":[{"type":"udp","tag":"plain","server":"9.9.9.9"}],
                    "final":"plain"},
             "outbounds":[{"type":"direct","tag":"direct"}],
             "route":{"rules":[{"action":"sniff"}],"final":"direct"}}
        """.trimIndent()
        val guarded = parse(
            SingBoxConfigs.guardForDevice(
                PerAppFront.mergeIntoSingBoxMain(main, lanes, auth = null),
                hijackDns = false,
            ),
        )
        assertUniqueLaneDns(guarded)
    }
}

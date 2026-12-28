package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.core.LogBus
import dev.cluvex.zedsecure.domain.config.AdultBlock
import dev.cluvex.zedsecure.domain.config.XrayJsonBuilder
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
 * v13: Serverless main DNS transport. Family DoH must ride the
 * config's masked freedom (finalmask hides the SNI), never a plain
 * direct freedom whose visible SNI/IP DPI kills in Iran. Adult
 * block and family resolver stay absolute; only the transport of
 * the DoH dial changes. LogBus must keep App/start lines under a
 * core debug flood.
 */
class RegressionV13Test {

    private fun parse(json: String): JsonObject =
        Json.parseToJsonElement(json).jsonObject

    private fun dnsModuleRule(root: JsonObject): JsonObject? =
        root["routing"]!!.jsonObject["rules"]!!.jsonArray
            .map { it.jsonObject }
            .firstOrNull { rule ->
                val tags = rule["inboundTag"]?.jsonArray
                    ?.map { it.jsonPrimitive.content }.orEmpty()
                "dns-module" in tags
            }

    @Test
    fun serverlessFamilyDohRidesMaskedFreedom() {
        val raw = """
        {"inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":10808}],
         "outbounds":[
           {"tag":"proxy","protocol":"freedom","settings":{"domainStrategy":"UseIP"},
            "streamSettings":{"finalmask":{"tcp":[{"type":"fragment","settings":{"packets":"tlshello"}}]}}},
           {"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"AsIs"}},
           {"tag":"block","protocol":"blackhole"}],
         "routing":{"rules":[{"type":"field","port":"443","outboundTag":"proxy"}]}}
        """.trimIndent()
        val root = parse(XrayJsonBuilder.normalizeRawJson(raw))
        // DNS module egress = masked proxy, not plain direct freedom.
        assertEquals("proxy", dnsModuleRule(root)?.get("outboundTag")?.jsonPrimitive?.content)
        val outboundTags = root["outbounds"]!!.jsonArray
            .map { it.jsonObject["tag"]?.jsonPrimitive?.contentOrNull }
        assertFalse("zed-family-dns-out" in outboundTags)
        // Family resolver + adult block unchanged.
        val dns = root["dns"]!!.jsonObject
        assertTrue(
            dns["servers"]!!.jsonArray.any {
                it.jsonPrimitive.contentOrNull == AdultBlock.FAMILY_DOH
            },
        )
        val rules = root["routing"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        assertEquals(AdultBlock.XRAY_BLOCK_TAG, rules[0]["outboundTag"]!!.jsonPrimitive.content)
    }

    @Test
    fun serverlessWithoutMaskKeepsPlainFamilyOutbound() {
        val raw = """
        {"inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":10808}],
         "outbounds":[
           {"tag":"proxy","protocol":"freedom","settings":{"domainStrategy":"AsIs"}},
           {"tag":"block","protocol":"blackhole"}],
         "routing":{"rules":[{"type":"field","port":"443","outboundTag":"proxy"}]}}
        """.trimIndent()
        val root = parse(XrayJsonBuilder.normalizeRawJson(raw))
        assertEquals(
            "zed-family-dns-out",
            dnsModuleRule(root)?.get("outboundTag")?.jsonPrimitive?.content,
        )
    }

    @Test
    fun logBusKeepsAppLinesUnderCoreFlood() {
        LogBus.clear()
        LogBus.append("I/Start: planning kind=xray serverless=true")
        repeat(9_000) { LogBus.append("I/sing-box: debug flood $it") }
        val texts = LogBus.entries.value.map { it.text }
        assertTrue(texts.any { it.contains("serverless=true") })
        LogBus.clear()
    }
}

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
 * v13 LogBus flood protection. (The v13 Serverless family-DoH
 * transport theory was disproven on the A54 — EOF either way — and
 * superseded by v14: Serverless keeps its own DNS upstream-exact.
 * See RegressionV14Test.)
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
        // Superseded by v14 (see RegressionV14Test): no family DoH
        // is injected into Serverless at all, masked or plain.
        val raw = """
        {"inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":10808}],
         "outbounds":[
           {"tag":"proxy","protocol":"freedom","settings":{"domainStrategy":"UseIP"},
            "streamSettings":{"finalmask":{"tcp":[{"type":"fragment","settings":{"packets":"tlshello"}}]}}},
           {"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"AsIs"}},
           {"tag":"block","protocol":"blackhole"}],
         "dns":{"tag":"dns-module","servers":["https://dns.google/dns-query"]},
         "routing":{"rules":[{"type":"field","port":"443","outboundTag":"proxy"}]}}
        """.trimIndent()
        val out = XrayJsonBuilder.normalizeRawJson(raw)
        val root = parse(out)
        assertEquals(null, dnsModuleRule(root))
        assertFalse(out.contains(AdultBlock.FAMILY_DOH))
        assertFalse(out.contains("zed-family-dns-out"))
        val rules = root["routing"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        assertEquals(AdultBlock.XRAY_BLOCK_TAG, rules[0]["outboundTag"]!!.jsonPrimitive.content)
    }

    @Test
    fun serverlessWithoutMaskKeepsPlainFamilyOutbound() {
        // Superseded by v14: no plain family outbound either.
        val raw = """
        {"inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":10808}],
         "outbounds":[
           {"tag":"proxy","protocol":"freedom","settings":{"domainStrategy":"AsIs"}},
           {"tag":"block","protocol":"blackhole"}],
         "routing":{"rules":[{"type":"field","port":"443","outboundTag":"proxy"}]}}
        """.trimIndent()
        val root = parse(XrayJsonBuilder.normalizeRawJson(raw))
        assertEquals(null, dnsModuleRule(root))
        val outboundTags = root["outbounds"]!!.jsonArray
            .map { it.jsonObject["tag"]?.jsonPrimitive?.contentOrNull }
        assertFalse("zed-family-dns-out" in outboundTags)
        assertTrue(outboundTags.isNotEmpty())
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

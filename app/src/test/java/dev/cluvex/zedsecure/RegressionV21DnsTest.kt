package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.domain.config.AdultBlock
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

/**
 * v21: Apps Script/MHR main + engine front DNS loop. The front
 * forced Cloudflare DoH for every engine; that query egresses
 * through MHR, whose block-doh refuses cloudflare-dns.com:443, so
 * every lookup died (closed pipe). bridgeEngine now passes
 * plainDns for KIND_APPS_SCRIPT (main/cross-chain, not lanes) and
 * the front resolves over plain TCP DNS to a literal IP. Every
 * other engine keeps forced DoH byte-identically, and the adult
 * routing rule stays first either way.
 */
class RegressionV21DnsTest {

    private fun parse(json: String): JsonObject =
        Json.parseToJsonElement(json).jsonObject

    private fun rules(root: JsonObject): List<JsonObject> =
        root["routing"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }

    private fun dnsServers(root: JsonObject): List<String> =
        root["dns"]!!.jsonObject["servers"]!!.jsonArray.map { entry ->
            entry.jsonPrimitive.contentOrNull
                ?: entry.jsonObject["address"]!!.jsonPrimitive.content
        }

    private fun assertAdultFirst(root: JsonObject) {
        val first = rules(root).first()
        assertEquals("block", first["outboundTag"]!!.jsonPrimitive.content)
        val domains = (first["domain"] as? JsonArray)
            ?.map { it.jsonPrimitive.content }.orEmpty()
        assertTrue(domains.any { it == "keyword:porn" })
    }

    @Test
    fun mhrFrontPlainDnsNoDohHostAnywhere() {
        // MHR bridge is TCP-only (udp = false), as startAppsScript
        // calls bridgeEngine.
        val out = XrayJsonBuilder.buildEngineFront(
            XrayJsonBuilder.EngineFront(port = 10900, udp = false),
            plainDns = true,
        )
        val root = parse(out)
        assertEquals("tcp://1.1.1.1:53", XrayJsonBuilder.PLAIN_DNS)
        assertTrue(dnsServers(root).isNotEmpty())
        assertTrue(dnsServers(root).all { it == XrayJsonBuilder.PLAIN_DNS })
        // Nothing for MHR block-doh to refuse: no DoH URL, no DoH
        // hostname pin left in hosts either.
        assertFalse(out.contains(AdultBlock.CLOUDFLARE_DOH))
        assertFalse(out.contains(AdultBlock.CLOUDFLARE_DOH_HOST))
        assertAdultFirst(root)
        // App DNS still hijacked into the DNS module (port 53 ->
        // dns-out), it just resolves plain now.
        assertTrue(rules(root).any {
            it["port"]?.jsonPrimitive?.contentOrNull == "53" &&
                it["outboundTag"]?.jsonPrimitive?.contentOrNull == "dns-out"
        })
        // The DNS module itself dials direct, never through MHR
        // (block-doh / fetch-mode 80-443-only would refuse it).
        val moduleRules = rules(root).filter {
            (it["inboundTag"] as? JsonArray)
                ?.any { t -> t.jsonPrimitive.contentOrNull == "dns-module" } == true
        }
        assertEquals(1, moduleRules.size)
        assertEquals(
            "direct",
            moduleRules.single()["outboundTag"]!!.jsonPrimitive.content,
        )
    }

    @Test
    fun defaultFrontForcedDohUnchanged() {
        val front = XrayJsonBuilder.EngineFront(port = 10900, udp = false)
        val implicit = XrayJsonBuilder.buildEngineFront(front)
        val explicit = XrayJsonBuilder.buildEngineFront(front, plainDns = false)
        // Other engines: byte-identical whether the new flag is
        // passed or not.
        assertEquals(implicit, explicit)
        val root = parse(implicit)
        assertTrue(dnsServers(root).all { it == AdultBlock.CLOUDFLARE_DOH })
        assertFalse(implicit.contains(XrayJsonBuilder.PLAIN_DNS))
        val hosts = root["dns"]!!.jsonObject["hosts"]!!.jsonObject
        assertEquals(
            listOf("1.1.1.1", "1.0.0.1"),
            hosts[AdultBlock.CLOUDFLARE_DOH_HOST]!!.jsonArray
                .map { it.jsonPrimitive.content },
        )
        assertAdultFirst(root)
        // No plain-DNS direct rule leaks into the default front.
        assertFalse(rules(root).any {
            (it["inboundTag"] as? JsonArray)
                ?.any { t -> t.jsonPrimitive.contentOrNull == "dns-module" } == true
        })
    }

    @Test
    fun plainDnsWinsOverUserDnsSettingsAndHostPins() {
        // User DNS settings / host pins must not smuggle the DoH
        // hostname back into an MHR front.
        val out = XrayJsonBuilder.buildEngineFront(
            XrayJsonBuilder.EngineFront(port = 10900, udp = false),
            options = XrayJsonBuilder.BuildOptions(
                remoteDns = AdultBlock.CLOUDFLARE_DOH,
                directDns = AdultBlock.CLOUDFLARE_DOH,
                dnsHosts = "example.com:1.2.3.4,cloudflare-dns.com:9.9.9.9",
            ),
            remoteDns = AdultBlock.CLOUDFLARE_DOH,
            plainDns = true,
        )
        assertFalse(out.contains(AdultBlock.CLOUDFLARE_DOH_HOST))
        val root = parse(out)
        assertTrue(dnsServers(root).all { it == XrayJsonBuilder.PLAIN_DNS })
        val hosts = root["dns"]!!.jsonObject["hosts"]!!.jsonObject
        assertEquals("1.2.3.4", hosts["example.com"]!!.jsonPrimitive.content)
        assertAdultFirst(root)
    }

    @Test
    fun plainDnsFakeDnsSplitEntriesAlsoPlain() {
        // FakeDNS real-answer entry rides the same resolver: plain,
        // never a DoH side channel.
        val out = XrayJsonBuilder.buildEngineFront(
            XrayJsonBuilder.EngineFront(port = 10900, udp = false),
            options = XrayJsonBuilder.BuildOptions(fakeDns = true),
            plainDns = true,
        )
        assertFalse(out.contains(AdultBlock.CLOUDFLARE_DOH))
        val servers = dnsServers(parse(out))
        assertTrue(servers.contains("fakedns"))
        assertTrue(
            servers.filter { it != "fakedns" }
                .all { it == XrayJsonBuilder.PLAIN_DNS },
        )
    }
}

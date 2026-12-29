package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.data.assets.GeoAssets
import dev.cluvex.zedsecure.domain.config.AdultBlock
import dev.cluvex.zedsecure.domain.config.LocalProxyAuth
import dev.cluvex.zedsecure.domain.config.PerAppFront
import dev.cluvex.zedsecure.domain.config.SingBoxConfigs
import dev.cluvex.zedsecure.domain.config.XrayJsonBuilder
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** v9 regressions from the A54 log 2026-12-28: per-app browsers dead
 *  on ip_version=6 reject, Aether credential clobber, forced-DoH EOF. */
class RegressionV10Test {

    private fun parse(json: String): JsonObject =
        Json.parseToJsonElement(json).jsonObject

    private fun rulesOf(root: JsonObject): List<JsonObject> =
        (root["route"]!!.jsonObject["rules"] as JsonArray).map { it.jsonObject }

    @Test
    fun perAppFrontIpv6OffSuppressesAaaaAndLanesBeforeReject() {
        val json = SingBoxConfigs.guardForDevice(
            PerAppFront.build(
                PerAppFront.lanes(mapOf("com.android.chrome" to "p1")),
                defaultXrayPort = 10808,
                ipv6 = false,
                auth = LocalProxyAuth.Credentials("u1", "p1"),
            ),
            hijackDns = false,
        )
        val root = parse(json)
        val dns = root["dns"]!!.jsonObject
        assertEquals("ipv4_only", dns["strategy"]!!.jsonPrimitive.content)
        val dnsRules = dns["rules"]!!.jsonArray.map { it.jsonObject }
        assertEquals(1, dnsRules.size)
        assertEquals(
            listOf("AAAA", "HTTPS", "SVCB"),
            dnsRules[0]["query_type"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
        assertEquals("predefined", dnsRules[0]["action"]!!.jsonPrimitive.content)
        assertEquals("NOERROR", dnsRules[0]["rcode"]!!.jsonPrimitive.content)
        // v22: the per-app front's own resolver is plain UDP DNS
        // to 1.1.1.1 detouring via the default lane — no
        // cloudflare-dns DoH dial to die EOF 1.1.1.1:443 through
        // a Serverless main/lane. AAAA suppression above is the
        // front dns.rules, unchanged.
        assertFalse(json.contains(AdultBlock.CLOUDFLARE_DOH_HOST))
        val servers = dns["servers"]!!.jsonArray.map { it.jsonObject }
        val plainServer = servers.first {
            it["tag"]?.jsonPrimitive?.contentOrNull == AdultBlock.SINGBOX_DNS_TAG
        }
        assertEquals("udp", plainServer["type"]!!.jsonPrimitive.content)
        assertEquals("1.1.1.1", plainServer["server"]!!.jsonPrimitive.content)
        assertEquals(
            PerAppFront.DEFAULT_TAG,
            plainServer["detour"]!!.jsonPrimitive.content,
        )

        val rules = rulesOf(root)
        fun idx(pred: (JsonObject) -> Boolean) = rules.indexOfFirst(pred)
        val sniff = idx { it["action"]?.jsonPrimitive?.contentOrNull == "sniff" }
        val hijack = idx { it["action"]?.jsonPrimitive?.contentOrNull == "hijack-dns" }
        val adult = idx { it.containsKey("domain_keyword") }
        val lane = idx {
            (it["package_name"] as? JsonArray)
                ?.any { p -> p.jsonPrimitive.content == "com.android.chrome" } == true
        }
        val v6Reject = idx {
            it["ip_version"]?.jsonPrimitive?.contentOrNull == "6" &&
                it["action"]?.jsonPrimitive?.contentOrNull == "reject"
        }
        // v14: the front never hijacks DNS; app DNS flows per
        // package into its lane/default Xray inbound.
        assertEquals(-1, hijack)
        assertTrue(sniff in 0 until adult)
        assertTrue(adult < lane)
        assertTrue(lane < v6Reject)
        // Lane outbound carries the session credential.
        val outbounds = root["outbounds"]!!.jsonArray.map { it.jsonObject }
        assertTrue(outbounds.all { it["username"]?.jsonPrimitive?.contentOrNull == "u1" })
    }

    @Test
    fun perAppFrontIpv6OnHasNoSuppression() {
        val json = SingBoxConfigs.guardForDevice(
            PerAppFront.build(
                PerAppFront.lanes(mapOf("com.android.chrome" to "p1")),
                defaultXrayPort = 10808,
                ipv6 = true,
                auth = null,
            ),
            hijackDns = false,
        )
        val root = parse(json)
        val dns = root["dns"]!!.jsonObject
        assertFalse(dns.containsKey("rules"))
        assertFalse(rulesOf(root).any {
            it["ip_version"]?.jsonPrimitive?.contentOrNull == "6"
        })
    }

    @Test
    fun secureXrayPreservesEgressAccounts() {
        val front = XrayJsonBuilder.buildEngineFront(
            XrayJsonBuilder.EngineFront(
                port = 10900,
                egress = XrayJsonBuilder.EngineEgress(10910, "aUser", "aPass"),
            ),
        )
        val out = LocalProxyAuth.secureXray(
            front, LocalProxyAuth.Credentials("u1", "p1"),
        )
        val root = parse(out)
        val inbounds = root["inbounds"]!!.jsonArray.map { it.jsonObject }
        val egress = inbounds.first {
            it["tag"]?.jsonPrimitive?.contentOrNull == "aether-egress"
        }
        val egressUsers = egress["settings"]!!.jsonObject["accounts"]!!.jsonArray
            .map { it.jsonObject["user"]!!.jsonPrimitive.content }
        // Aether's own credential survives; v11 no longer passwords
        // internal inbounds (only main/lane inbounds are ours).
        assertTrue("aUser" in egressUsers)
        assertFalse("u1" in egressUsers)
        // Engine outbound (to no-auth Aether bind) sends no credential.
        val outbounds = root["outbounds"]!!.jsonArray.map { it.jsonObject }
        val proxy = outbounds.first {
            it["tag"]?.jsonPrimitive?.contentOrNull == "proxy"
        }
        val settings = proxy["settings"]!!.jsonObject
        assertFalse(settings.containsKey("user"))
        assertFalse(settings.containsKey("pass"))
        // Normal Cloudflare DoH is hostname + hosts pin in the front,
        // never an IP-literal URL.
        assertFalse(out.contains("https://1.1.1.1/dns-query"))
        assertTrue(out.contains(AdultBlock.CLOUDFLARE_DOH))
        assertTrue(out.contains(AdultBlock.CLOUDFLARE_DOH_HOST))
    }

    @Test
    fun serverlessRawKeepsOwnDnsRuleVerbatim() { // v14: own dns verbatim, no forced DoH
        val raw = """
        {"inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":10808}],
         "outbounds":[
           {"tag":"proxy","protocol":"freedom","settings":{"domainStrategy":"AsIs"}},
           {"tag":"direct","protocol":"freedom"},
           {"tag":"block","protocol":"blackhole"}],
         "dns":{"tag":"dns-module","queryStrategy":"UseIP",
                "servers":[{"address":"https://dns.google/dns-query","tag":"remote"}]},
         "routing":{"domainStrategy":"AsIs","rules":[
           {"type":"field","inboundTag":["dns-module"],"outboundTag":"direct"},
           {"type":"field","port":"443","outboundTag":"proxy"}]}}
        """.trimIndent()
        val out = XrayJsonBuilder.normalizeRawJson(
            raw, options = XrayJsonBuilder.BuildOptions(enableIpv6 = false),
        )
        val root = parse(out)
        val rules = (root["routing"]!!.jsonObject["rules"] as JsonArray)
            .map { it.jsonObject }
        // Adult rule first.
        assertEquals(
            AdultBlock.XRAY_BLOCK_TAG,
            rules[0]["outboundTag"]!!.jsonPrimitive.content,
        )
        // Exactly one dns-module rule: the config's own (direct).
        val dnsRules = rules.filter {
            (it["inboundTag"] as? JsonArray)
                ?.any { t -> t.jsonPrimitive.content == "dns-module" } == true
        }
        assertEquals(1, dnsRules.size)
        assertEquals("direct", dnsRules[0]["outboundTag"]!!.jsonPrimitive.content)
        val dns = root["dns"]!!.jsonObject
        // Own dns exactly upstream (v14), even with IPv6 off.
        assertEquals("UseIP", dns["queryStrategy"]!!.jsonPrimitive.content)
        val servers = dns["servers"]!!.jsonArray
        assertEquals(
            "https://dns.google/dns-query",
            servers[0].jsonObject["address"]!!.jsonPrimitive.content,
        )
        assertFalse(out.contains(AdultBlock.CLOUDFLARE_DOH))
    }

    @Test
    fun serverlessRawWithoutDnsRuleGetsNoForcedDnsOutbound() {
        // Superseded by v14: no forced-DNS outbound, no prepended
        // dns-module rule; port 53 hijacks into the own dns-module
        // and the config's own rules decide its egress.
        val raw = """
        {"inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":10808}],
         "outbounds":[
           {"tag":"proxy","protocol":"freedom"},
           {"tag":"block","protocol":"blackhole"}],
         "routing":{"rules":[{"type":"field","port":"443","outboundTag":"proxy"}]}}
        """.trimIndent()
        val out = XrayJsonBuilder.normalizeRawJson(raw)
        val root = parse(out)
        val outbounds = root["outbounds"]!!.jsonArray.map { it.jsonObject }
        assertFalse(outbounds.any {
            it["tag"]?.jsonPrimitive?.contentOrNull == "zed-dns-out"
        })
        val rules = (root["routing"]!!.jsonObject["rules"] as JsonArray)
            .map { it.jsonObject }
        assertFalse(rules.any {
            (it["inboundTag"] as? JsonArray)
                ?.any { t -> t.jsonPrimitive.content == "dns-module" } == true
        })
        assertTrue(rules.any {
            it["port"]?.jsonPrimitive?.contentOrNull == "53" &&
                it["outboundTag"]?.jsonPrimitive?.contentOrNull == "dns-out"
        })
    }

    @Test
    fun customAssetNamesWithSpacesAndPersianAreVisible() {
        // v9 hid such files: sanitize rejected them and enumeration
        // filtered them out, so an added file never appeared.
        assertEquals("my geo.dat", GeoAssets.sanitizeCustomName("my geo.dat"))
        assertEquals("فایل من.dat", GeoAssets.sanitizeCustomName("فایل من.DAT"))
        assertEquals(
            "geoip-only-cn-private.dat",
            GeoAssets.sanitizeCustomName("geoip-only-cn-private.dat"),
        )
        assertEquals(
            "psiphon_servers.dat",
            GeoAssets.suggestedCustomName("psiphon_servers.dat", emptySet()),
        )
    }
}

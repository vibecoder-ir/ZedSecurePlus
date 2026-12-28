package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.domain.config.AdultBlock
import dev.cluvex.zedsecure.domain.config.DomainKillSwitch
import dev.cluvex.zedsecure.domain.config.Ikev2Engine
import dev.cluvex.zedsecure.domain.config.Ikev2Profile
import dev.cluvex.zedsecure.domain.config.PerAppFront
import dev.cluvex.zedsecure.domain.config.SingBoxConfigs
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
 * v18 (single final): the Routing screen shows the adult block as a
 * locked, always-on entry — no setting, no off switch. These tests
 * pin the enforcement behind that row in every mode: Xray assemble
 * (link/chain/autoselect/engine front), raw + Serverless (own DNS
 * kept, adult rule first, adult host pins stripped), sing-box
 * main/front, per-app front, domain kill switch (merged + blocklist
 * -only), and the IKEv2 sing-box form StartPlanner forces (the
 * system IKEv2 engine cannot enforce the block).
 */
class AdultBlockRoutingTest {

    private fun parse(json: String): JsonObject =
        Json.parseToJsonElement(json).jsonObject

    private fun xrayRules(root: JsonObject): List<JsonObject> =
        root["routing"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }

    private fun singBoxRules(root: JsonObject): List<JsonObject> =
        root["route"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }

    private fun domains(rule: JsonObject): List<String> =
        (rule["domain"] as? JsonArray)?.map { it.jsonPrimitive.content }.orEmpty()

    @Test
    fun lockedAlwaysOnAndLogLine() {
        assertTrue(AdultBlock.ALWAYS_ON)
        assertEquals("I/AdultBlock stage=routing always-on", AdultBlock.ROUTING_LOG_LINE)
    }

    @Test
    fun engineFrontAdultFirstCloudflareDns() {
        val out = XrayJsonBuilder.buildEngineFront(
            XrayJsonBuilder.EngineFront(port = 10900, udp = true),
        )
        val root = parse(out)
        val first = xrayRules(root).first()
        assertEquals("block", first["outboundTag"]!!.jsonPrimitive.content)
        assertTrue(domains(first).any { it == "keyword:porn" })
        assertTrue(domains(first).any { it.startsWith("regexp:") })
        // No geo files in this build: geosite must not be emitted
        // (the core could not load it); keyword/regex still block.
        assertFalse(domains(first).any { it == AdultBlock.GEOSITE })
        assertTrue(out.contains(AdultBlock.CLOUDFLARE_DOH))
        assertFalse(out.contains("8.8.8.8"))
    }

    @Test
    fun serverlessOwnDnsKeptAdultRuleFirstHostPinsStripped() {
        val raw = """
        {"inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":10808}],
         "outbounds":[
           {"tag":"tcp-oob-try","protocol":"freedom","settings":{"domainStrategy":"UseIP"},
            "streamSettings":{"finalmask":{"tcp":[{"type":"fragment"}]}}},
           {"tag":"dns-out","protocol":"dns"},
           {"tag":"block","protocol":"blackhole"}],
         "dns":{"tag":"dns-module","queryStrategy":"UseIP",
                "servers":[{"address":"https://dns.google/dns-query","tag":"remote"}],
                "hosts":{"example.com":"1.2.3.4","pornhub.example":"5.6.7.8",
                         "cloudflare-dns.com":"9.9.9.9"}},
         "routing":{"domainStrategy":"AsIs","rules":[
           {"type":"field","port":"443","outboundTag":"tcp-oob-try"}]}}
        """.trimIndent()
        val out = XrayJsonBuilder.normalizeRawJson(raw)
        val root = parse(out)
        val first = xrayRules(root).first()
        assertEquals(
            AdultBlock.XRAY_BLOCK_TAG,
            first["outboundTag"]!!.jsonPrimitive.content,
        )
        assertTrue(domains(first).any { it == "keyword:porn" })
        // Serverless keeps its own resolver (no Cloudflare DoH forced)…
        val dns = root["dns"]!!.jsonObject
        assertTrue(dns.toString().contains("dns.google"))
        assertFalse(dns.toString().contains(AdultBlock.CLOUDFLARE_DOH))
        // …but adult pins are stripped, benign kept. A
        // cloudflare-dns.com pin stays: on Serverless it is the
        // config's own resolver bootstrap (forced DoH is off).
        val hosts = dns["hosts"]!!.jsonObject
        assertTrue(hosts.containsKey("example.com"))
        assertFalse(hosts.containsKey("pornhub.example"))
        assertTrue(hosts.containsKey(AdultBlock.CLOUDFLARE_DOH_HOST))
    }

    @Test
    fun singBoxMainAdultRuleCloudflareDnsHostPinsStripped() {
        val raw = """
        {"inbounds":[{"type":"tun","tag":"tun-in"}],
         "outbounds":[{"type":"direct","tag":"direct"}],
         "dns":{"servers":[{"type":"udp","tag":"plain","server":"8.8.8.8"}],
                "final":"plain",
                "hosts":{"example.com":["1.2.3.4"],"xvideos.example":["5.6.7.8"]}},
         "route":{"rules":[{"domain_suffix":["example.com"],"outbound":"direct"}],
                  "final":"direct"}}
        """.trimIndent()
        val root = parse(SingBoxConfigs.guardForDevice(raw))
        val rules = singBoxRules(root)
        val adult = rules.indexOfFirst { it.containsKey("domain_keyword") }
        val user = rules.indexOfFirst {
            (it["domain_suffix"] as? JsonArray)
                ?.any { s -> s.jsonPrimitive.content == "example.com" } == true
        }
        assertTrue(adult >= 0 && (user < 0 || adult < user))
        val dns = root["dns"]!!.jsonObject
        assertEquals(
            AdultBlock.SINGBOX_DNS_TAG,
            dns["final"]!!.jsonPrimitive.content,
        )
        assertFalse(dns.toString().contains("8.8.8.8"))
        val hosts = dns["hosts"]!!.jsonObject
        assertTrue(hosts.containsKey("example.com"))
        assertFalse(hosts.containsKey("xvideos.example"))
    }

    @Test
    fun perAppFrontAndKillSwitchKeepAdultAhead() {
        val lanes = PerAppFront.lanes(mapOf("com.android.chrome" to "p1"))
        val front = parse(
            SingBoxConfigs.guardForDevice(
                PerAppFront.build(lanes, defaultXrayPort = 10808, auth = null),
                hijackDns = false,
            ),
        )
        val frontRules = singBoxRules(front)
        val adult = frontRules.indexOfFirst { it.containsKey("domain_keyword") }
        val lane = frontRules.indexOfFirst { it.containsKey("package_name") }
        assertTrue(adult >= 0 && adult < lane)

        val lists = DomainKillSwitch.listsOf(listOf("ads.example.com"), emptyList())
        val merged = parse(
            DomainKillSwitch.mergeIntoSingBox(
                PerAppFront.build(lanes, defaultXrayPort = 10808, auth = null),
                lists,
            ),
        )
        val mergedRules = singBoxRules(merged)
        val mAdult = mergedRules.indexOfFirst { it.containsKey("domain_keyword") }
        val mKill = mergedRules.indexOfFirst {
            (it["domain_suffix"] as? JsonArray)
                ?.any { s -> s.jsonPrimitive.content == "ads.example.com" } == true
        }
        val mLane = mergedRules.indexOfFirst { it.containsKey("package_name") }
        assertTrue(mAdult >= 0 && mAdult < mKill && mKill < mLane)

        // Blocklist-only (VPN off): adult reject + Cloudflare DNS too.
        val only = DomainKillSwitch.blocklistOnlyConfig(lists)
        assertTrue(only.contains("domain_keyword"))
        assertTrue(only.contains(AdultBlock.SINGBOX_DNS_TAG))
        assertTrue(only.contains(AdultBlock.CLOUDFLARE_DOH_HOST))
    }

    @Test
    fun ikev2SingBoxFormValidCertAliasFormRefused() {
        // StartPlanner forces this form; the platform IKEv2 engine
        // has no DNS pinning / routing layer to enforce the block.
        val eap = Ikev2Profile(
            server = "vpn.example.com", username = "u", password = "p",
        )
        assertTrue(eap.copy(engine = Ikev2Engine.SING_BOX).isValid)
        val certAliasOnly = Ikev2Profile(
            server = "vpn.example.com",
            authType = dev.cluvex.zedsecure.domain.config.Ikev2Auth.CERTIFICATE,
            userCertAlias = "alias",
        )
        assertTrue(certAliasOnly.isValid)
        assertFalse(certAliasOnly.copy(engine = Ikev2Engine.SING_BOX).isValid)
    }
}

package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.core.LogBus
import dev.cluvex.zedsecure.core.LogSource
import dev.cluvex.zedsecure.domain.config.CustomConfig
import dev.cluvex.zedsecure.domain.config.XrayJsonBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v15, from the A54 MITM/MHR log: MITM-DomainFronting_v23 raw
 * config (own inbounds 10808/11666/11777, socks outbounds to
 * 127.0.0.1) got family DoH forced in and DNS died EOF;
 * MasterHttpRelay relay returned HTML (deployment access) and
 * MITM TLS failed CERTIFICATE_UNKNOWN (CA not trusted), with no
 * stage logs to prove either. Fix: MITM/serverless-like raw keeps
 * own DNS, MHR/MITM stage logs are first-class LogBus sources.
 */
class RegressionV15Test {

    private val mitmRaw = """
        {"inbounds":[
           {"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":10808},
           {"tag":"mitm-in","protocol":"dokodemo-door","listen":"127.0.0.1","port":11666},
           {"tag":"tls-in","protocol":"dokodemo-door","listen":"127.0.0.1","port":11777}],
         "outbounds":[
           {"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"AsIs"}},
           {"tag":"to-mitm","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":11666}]}},
           {"tag":"dns-out","protocol":"dns"},
           {"tag":"block","protocol":"blackhole"}],
         "dns":{"tag":"dns-module","servers":[{"address":"https://dns.google/dns-query"}]},
         "routing":{"rules":[{"type":"field","outboundTag":"direct"}]}}
    """.trimIndent()

    @Test
    fun mitmRawKeepsOwnDnsNoFamily() {
        assertTrue(CustomConfig.isMitmOrServerless(mitmRaw))
        val out = XrayJsonBuilder.normalizeRawJson(mitmRaw)
        assertFalse(out.contains("family.cloudflare-dns.com"))
        assertFalse(out.contains("zed-family-dns-out"))
        assertTrue(out.contains("dns.google"))
    }

    @Test
    fun realProxyRawIsNotMitm() {
        val vless = """{"outbounds":[{"tag":"proxy","protocol":"vless",
            "settings":{"vnext":[{"address":"example.com","port":443,"users":[{"id":"x"}]}]}},
            {"tag":"direct","protocol":"freedom"}]}"""
        assertFalse(CustomConfig.isMitmOrServerless(vless))
        val remoteSocks = """{"outbounds":[
            {"tag":"s","protocol":"socks","settings":{"servers":[{"address":"203.0.113.9","port":1080}]}},
            {"tag":"direct","protocol":"freedom"}]}"""
        assertFalse(CustomConfig.isMitmOrServerless(remoteSocks))
    }

    @Test
    fun mhrMitmLogSources() {
        assertEquals(LogSource.Mhr, LogBus.sourceOfTag("MHR"))
        assertEquals(LogSource.Mhr, LogBus.sourceOfTag("AppsScript"))
        assertEquals(LogSource.Mitm, LogBus.sourceOfTag("MITM"))
        assertEquals(LogSource.Mitm, LogBus.sourceOfTag("MitmCa"))
    }
}

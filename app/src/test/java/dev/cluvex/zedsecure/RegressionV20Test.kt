package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.domain.config.CustomConfig
import dev.cluvex.zedsecure.domain.config.XrayJsonBuilder
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** v20: no family DNS anywhere; serverless/MITM own DNS verbatim; mycert. */
class RegressionV20Test {
    private val mitm = """{"remarks":"MITM-DomainFronting-v29-oob",
      "dns":{"servers":[{"tag":"no-filter-dns","address":"h2c+one://one.one.one.one/dns-query"}]},
      "inbounds":[{"tag":"mixed-in","listen":"127.0.0.1","port":10808,"protocol":"mixed"},
        {"tag":"tls-decrypt-h11","listen":"127.0.0.1","port":11666,"protocol":"tunnel",
         "streamSettings":{"security":"tls","tlsSettings":{"certificates":[
           {"usage":"issue","certificateFile":"mycert.crt","keyFile":"mycert.key"}]}}}],
      "outbounds":[{"tag":"block","protocol":"block"},{"tag":"tcp-direct","protocol":"direct"}],
      "routing":{"rules":[{"outboundTag":"tcp-direct","port":443}]}}"""

    @Test fun mitmOwnDnsVerbatimNoFamilyMycert() {
        assertTrue(CustomConfig.isMitmOrServerless(mitm))
        val out = XrayJsonBuilder.normalizeRawJson(mitm)
        assertFalse(out.contains("family.cloudflare-dns.com"))
        assertFalse(out.contains("1.1.1.3"))
        assertTrue(out.contains("one.one.one.one"))
        assertTrue(out.contains("mycert.crt")); assertTrue(out.contains("mycert.key"))
        assertFalse(out.contains("zed-mitm-ca"))
    }

    @Test fun serverlessRemarksDetected() {
        val raw = """{"remarks":"Serverless-X","outbounds":[
          {"tag":"proxy","protocol":"socks","settings":{"servers":[{"address":"1.2.3.4","port":1080}]}}]}"""
        assertTrue(CustomConfig.isMitmOrServerless(raw))
    }
}

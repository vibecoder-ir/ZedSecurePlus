package dev.cluvex.zedsecure

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** v19: MITM-DomainFronting v29 tls-decrypt inbounds CA files;
 *  v20: canonical pair is mycert.* again. */
class RegressionV19Test {
    @Test fun v29TlsDecryptInboundsKeepMycert() {
        val raw = """{"remarks":"MITM-DomainFronting-v29-oob",
          "inbounds":[
            {"tag":"mixed-in","listen":"127.0.0.1","port":10808,"protocol":"mixed","settings":{"udp":true}},
            {"tag":"tls-decrypt-h11","listen":"127.0.0.1","port":11666,"protocol":"tunnel",
             "settings":{"network":"tcp","rewritePort":443,"followRedirect":true},
             "streamSettings":{"security":"tls","tlsSettings":{"alpn":["http/1.1","h2"],
               "certificates":[{"usage":"issue","certificateFile":"mycert.crt","keyFile":"mycert.key"}]}}},
            {"tag":"tls-decrypt-h211","listen":"127.0.0.1","port":11777,"protocol":"tunnel",
             "settings":{"network":"tcp","rewritePort":443,"followRedirect":true},
             "streamSettings":{"security":"tls","tlsSettings":{"alpn":["h2","http/1.1"],
               "certificates":[{"usage":"issue","certificateFile":"./mycert.crt","keyFile":"assets/mycert.key"}]}}}],
          "outbounds":[{"tag":"direct","protocol":"freedom"}],
          "routing":{"rules":[{"type":"field","outboundTag":"direct"}]}}"""
        val out = dev.cluvex.zedsecure.domain.config.XrayJsonBuilder.normalizeRawJson(raw)
        // Bare mycert.* stays; ./mycert.crt and assets/mycert.key
        // normalize to the bare canonical names the core resolves.
        assertTrue(out.contains("\"certificateFile\": \"mycert.crt\"") ||
            out.contains("\"certificateFile\":\"mycert.crt\""))
        assertTrue(out.contains("\"keyFile\": \"mycert.key\"") ||
            out.contains("\"keyFile\":\"mycert.key\""))
        assertFalse(out.contains("./mycert.crt")); assertFalse(out.contains("assets/mycert.key"))
        assertTrue(out.contains("tls-decrypt-h11")); assertTrue(out.contains("11666"))
    }
    @Test fun v29TlsDecryptInboundsRewritePreviousNamesToMycert() {
        val raw = """{"remarks":"MITM-DomainFronting-v29-oob",
          "inbounds":[
            {"tag":"tls-decrypt-h11","listen":"127.0.0.1","port":11666,"protocol":"tunnel",
             "settings":{"network":"tcp","rewritePort":443,"followRedirect":true},
             "streamSettings":{"security":"tls","tlsSettings":{"alpn":["http/1.1","h2"],
               "certificates":[{"usage":"issue","certificateFile":"zed-mitm-ca.crt","keyFile":"zed-mitm-ca.key"}]}}},
            {"tag":"tls-decrypt-h211","listen":"127.0.0.1","port":11777,"protocol":"tunnel",
             "settings":{"network":"tcp","rewritePort":443,"followRedirect":true},
             "streamSettings":{"security":"tls","tlsSettings":{"alpn":["h2","http/1.1"],
               "certificates":[{"usage":"issue","certificateFile":"./zed-mitm-ca.crt","keyFile":"assets/zed-mitm-ca.key"}]}}}],
          "outbounds":[{"tag":"direct","protocol":"freedom"}],
          "routing":{"rules":[{"type":"field","outboundTag":"direct"}]}}"""
        val out = dev.cluvex.zedsecure.domain.config.XrayJsonBuilder.normalizeRawJson(raw)
        assertTrue(out.contains("\"certificateFile\": \"mycert.crt\"") ||
            out.contains("\"certificateFile\":\"mycert.crt\""))
        assertTrue(out.contains("\"keyFile\": \"mycert.key\"") ||
            out.contains("\"keyFile\":\"mycert.key\""))
        assertFalse(out.contains("zed-mitm-ca.crt")); assertFalse(out.contains("zed-mitm-ca.key"))
        assertTrue(out.contains("tls-decrypt-h11")); assertTrue(out.contains("11666"))
    }
}

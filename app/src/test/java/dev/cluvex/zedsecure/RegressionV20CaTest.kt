package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.domain.config.MasterHttpRelayCa
import dev.cluvex.zedsecure.domain.config.MitmDomainFronting
import dev.cluvex.zedsecure.domain.config.PersonalCaKind
import dev.cluvex.zedsecure.domain.config.XrayJsonBuilder
import dev.cluvex.zedsecure.ui.platform.MitmCaInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v20: MITM and MHR each own a separate CA pair — MITM keeps the
 * canonical mycert.crt/mycert.key in the asset dir (raw-config
 * reference), MHR gets mhr-ca.crt/mhr-ca.key in its own dir, so
 * generating/replacing one can never overwrite the other.
 */
class RegressionV20CaTest {
    @Test fun mitmPairIsCanonicalMycertInAssets() {
        assertEquals("mycert.crt", MitmDomainFronting.CERT_FILE)
        assertEquals("mycert.key", MitmDomainFronting.KEY_FILE)
        assertEquals("mycert.crt", PersonalCaKind.MITM.certFile)
        assertEquals("mycert.key", PersonalCaKind.MITM.keyFile)
        assertEquals("assets", PersonalCaKind.MITM.dirName)
    }

    @Test fun mhrPairIsDistinctNameAndDir() {
        assertEquals("mhr-ca.crt", MasterHttpRelayCa.CERT_FILE)
        assertEquals("mhr-ca.key", MasterHttpRelayCa.KEY_FILE)
        assertEquals("mhr-ca.crt", PersonalCaKind.MHR.certFile)
        assertEquals("mhr-ca.key", PersonalCaKind.MHR.keyFile)
        assertEquals("mhr-ca", PersonalCaKind.MHR.dirName)
        // No shared file or directory between the two pairs.
        assertNotEquals(PersonalCaKind.MITM.certFile, PersonalCaKind.MHR.certFile)
        assertNotEquals(PersonalCaKind.MITM.keyFile, PersonalCaKind.MHR.keyFile)
        assertNotEquals(PersonalCaKind.MITM.dirName, PersonalCaKind.MHR.dirName)
        assertNotEquals(PersonalCaKind.MITM.subjectLabel, PersonalCaKind.MHR.subjectLabel)
    }

    @Test fun rawConfigRewriteNeverProducesMhrNames() {
        // MITM raw configs keep referencing mycert.*; the MHR pair is
        // never written into a config (it is not in the asset dir).
        val raw = """{"remarks":"MITM-DomainFronting-v29-oob","inbounds":[
          {"tag":"tls-decrypt","listen":"127.0.0.1","port":11666,"protocol":"tunnel",
           "settings":{"network":"tcp","rewritePort":443,"followRedirect":true},
           "streamSettings":{"security":"tls","tlsSettings":{"alpn":["h2","http/1.1"],
             "certificates":[{"usage":"issue","certificateFile":"./mycert.crt","keyFile":"assets/mycert.key"}]}}}],
          "outbounds":[{"tag":"direct","protocol":"freedom"}]}"""
        val out = XrayJsonBuilder.normalizeRawJson(raw)
        assertTrue(out.contains("mycert.crt"))
        assertTrue(out.contains("mycert.key"))
        assertFalse(out.contains("mhr-ca"))
    }

    @Test fun caInfoCarriesKindNamesAndShortFingerprint() {
        val fp = (1..32).joinToString(":") { "%02X".format(it) }
        val mhr = MitmCaInfo(
            supported = true,
            present = true,
            fingerprintSha256 = fp,
            kind = PersonalCaKind.MHR,
            installed = false,
        )
        assertEquals("mhr-ca.crt", mhr.certFile)
        assertEquals("mhr-ca.key", mhr.keyFile)
        assertEquals("01:02:03:…:1F:20", mhr.fingerprintShort)
        assertEquals(false, mhr.installed)
        val mitm = MitmCaInfo(supported = true, present = false)
        assertEquals(PersonalCaKind.MITM, mitm.kind)
        assertEquals("mycert.crt", mitm.certFile)
        assertEquals(null, mitm.installed)
    }
}

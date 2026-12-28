package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.domain.config.AppsScriptProfile
import dev.cluvex.zedsecure.domain.config.MitmDomainFronting
import dev.cluvex.zedsecure.domain.config.PerAppFront
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** v17: mhrv-rs v1.9.38 settings + zed-mitm-ca rename. */
class RegressionV17Test {
    @Test fun mhrDefaultsMatchScreenshots() {
        val p = AppsScriptProfile(kind = AppsScriptProfile.KIND_MASTER_HTTP_RELAY).normalized()
        assertEquals(AppsScriptProfile.MHR_MODE_MITM, p.mhrMode)
        assertEquals("216.239.38.120", p.googleIp)
        assertEquals("ww.google.com", AppsScriptProfile.DEFAULT_MHR_FRONT)
        assertEquals(14, p.enabledSnis.size)
        assertTrue("chromewebstore.google.com" in p.enabledSnis)
        assertTrue(p.verifyUpstreamTls); assertFalse(p.youtubeThroughRelay)
        assertEquals("info", p.logLevel); assertEquals(2, p.parallelRelay)
        assertTrue(p.blockQuic); assertTrue(p.blockStunTurn); assertTrue(p.blockDoh)
        assertFalse(p.bypassDoh); assertEquals(10, p.coalesceStepMs)
        assertEquals(1004, p.coalesceMaxMs); assertEquals("", p.upstreamSocks5)
        assertEquals(AppsScriptProfile.SPLIT_ALL, p.appSplitMode)
    }
    @Test fun normalizationClampsAndValidates() {
        val p = AppsScriptProfile(
            kind = AppsScriptProfile.KIND_MASTER_HTTP_RELAY,
            mhrMode = "bogus", googleIp = "999.1.1.1", parallelRelay = 99,
            coalesceStepMs = 999, coalesceMaxMs = 99999, upstreamSocks5 = "0",
            logLevel = "trace", appSplitMode = "bogus",
        ).normalized()
        assertEquals(AppsScriptProfile.MHR_MODE_MITM, p.mhrMode)
        assertEquals(4, p.parallelRelay); assertEquals(100, p.coalesceStepMs)
        assertEquals(5000, p.coalesceMaxMs); assertEquals("", p.upstreamSocks5)
        assertEquals("info", p.logLevel)
        assertEquals(AppsScriptProfile.SPLIT_ALL, p.appSplitMode)
        val direct = AppsScriptProfile(
            kind = AppsScriptProfile.KIND_MASTER_HTTP_RELAY,
            mhrMode = AppsScriptProfile.MHR_MODE_DIRECT,
        ).normalized()
        assertTrue(direct.isValid)
    }
    @Test fun frontSplitAndBlocks() {
        val only = PerAppFront.build(
            emptyList(), 10808,
            mhr = PerAppFront.MhrFront(
                splitMode = AppsScriptProfile.SPLIT_ONLY,
                splitPackages = listOf("com.android.chrome"),
            ),
        )
        assertTrue(only.contains("com.android.chrome"))
        assertTrue(only.contains(PerAppFront.DIRECT_TAG))
        assertTrue(only.contains("\"final\":\"${PerAppFront.DIRECT_TAG}\"") ||
            only.contains("\"final\": \"${PerAppFront.DIRECT_TAG}\""))
        assertTrue(only.contains("3478")); assertTrue(only.contains("853"))
        val except = PerAppFront.build(
            emptyList(), 10808,
            mhr = PerAppFront.MhrFront(
                splitMode = AppsScriptProfile.SPLIT_EXCEPT,
                splitPackages = listOf("com.android.chrome"),
                blockQuic = false, blockStunTurn = false, blockDoh = false,
            ),
        )
        assertFalse(except.contains("3478"))
    }
    @Test fun rawMitmConfigRewritesCertNames() {
        val raw = """{"inbounds":[{"tag":"mitm-in","protocol":"dokodemo-door","listen":"127.0.0.1","port":11666,"settings":{"address":"127.0.0.1","port":443,"network":"tcp"}}],
          "outbounds":[{"tag":"direct","protocol":"freedom","settings":{},"streamSettings":{"security":"tls","tlsSettings":{"certificates":[{"certificateFile":"mycert.crt","keyFile":"mycert.key"}]}}}],
          "routing":{"rules":[{"type":"field","outboundTag":"direct"}]}}"""
        val out = dev.cluvex.zedsecure.domain.config.XrayJsonBuilder.normalizeRawJson(raw)
        assertTrue(out.contains("zed-mitm-ca.crt")); assertTrue(out.contains("zed-mitm-ca.key"))
        assertFalse(out.contains("mycert.crt")); assertFalse(out.contains("mycert.key"))
    }
    @Test fun caRenamedWithLegacyCompat() {
        assertEquals("zed-mitm-ca.crt", MitmDomainFronting.CERT_FILE)
        assertEquals("zed-mitm-ca.key", MitmDomainFronting.KEY_FILE)
        assertEquals("mycert.crt", MitmDomainFronting.LEGACY_CERT_FILE)
        assertEquals("mycert.key", MitmDomainFronting.LEGACY_KEY_FILE)
    }
}

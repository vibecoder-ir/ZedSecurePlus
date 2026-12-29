package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.domain.config.AppsScriptProfile
import dev.cluvex.zedsecure.domain.config.MitmDomainFronting
import dev.cluvex.zedsecure.domain.config.PerAppFront
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** v17: mhrv-rs v1.9.38 settings + CA names (canonical mycert.* since v20). */
class RegressionV17Test {
    @Test fun mhrDefaultsMatchScreenshots() {
        val p = AppsScriptProfile(kind = AppsScriptProfile.KIND_MASTER_HTTP_RELAY).normalized()
        assertEquals(AppsScriptProfile.MHR_MODE_MITM, p.mhrMode)
        assertEquals("216.239.38.120", p.googleIp)
        assertEquals("ww.google.com", AppsScriptProfile.DEFAULT_MHR_FRONT)
        assertEquals(14, p.enabledSnis.size)
        assertTrue("chromewebstore.google.com" in p.enabledSnis)
        assertTrue(p.verifyUpstreamTls); assertTrue(p.youtubeThroughRelay) // v29 default ON (A54)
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
    @Test fun rawMitmConfigKeepsMycertNames() {
        // patterniha/PattNG raw configs reference mycert.* — canonical
        // again since v20, so they pass through (bare) unchanged.
        val raw = """{"inbounds":[{"tag":"mitm-in","protocol":"dokodemo-door","listen":"127.0.0.1","port":11666,"settings":{"address":"127.0.0.1","port":443,"network":"tcp"}}],
          "outbounds":[{"tag":"direct","protocol":"freedom","settings":{},"streamSettings":{"security":"tls","tlsSettings":{"certificates":[{"certificateFile":"mycert.crt","keyFile":"mycert.key"}]}}}],
          "routing":{"rules":[{"type":"field","outboundTag":"direct"}]}}"""
        val out = dev.cluvex.zedsecure.domain.config.XrayJsonBuilder.normalizeRawJson(raw)
        assertTrue(out.contains("mycert.crt")); assertTrue(out.contains("mycert.key"))
        assertFalse(out.contains(MitmDomainFronting.LEGACY_CERT_FILE))
        assertFalse(out.contains(MitmDomainFronting.LEGACY_KEY_FILE))
    }
    @Test fun rawMitmConfigRewritesPreviousCaNames() {
        // A config saved under the v17-v19 names: certificateFile/
        // keyFile basenames (bare or pathed) become mycert.*.
        val raw = """{"remarks":"saved-v19",
          "inbounds":[{"tag":"mitm-in","protocol":"dokodemo-door","listen":"127.0.0.1","port":11666,"settings":{"address":"127.0.0.1","port":443,"network":"tcp"},
            "streamSettings":{"security":"tls","tlsSettings":{"certificates":[{"certificateFile":"assets/zed-mitm-ca.crt","keyFile":"./zed-mitm-ca.key"}]}}}],
          "outbounds":[{"tag":"direct","protocol":"freedom"}],
          "routing":{"rules":[{"type":"field","outboundTag":"direct"}]}}"""
        val out = dev.cluvex.zedsecure.domain.config.XrayJsonBuilder.normalizeRawJson(raw)
        assertTrue(out.contains("\"certificateFile\": \"mycert.crt\"") ||
            out.contains("\"certificateFile\":\"mycert.crt\""))
        assertTrue(out.contains("\"keyFile\": \"mycert.key\"") ||
            out.contains("\"keyFile\":\"mycert.key\""))
        assertFalse(out.contains(MitmDomainFronting.LEGACY_CERT_FILE))
        assertFalse(out.contains(MitmDomainFronting.LEGACY_KEY_FILE))
    }
    @Test fun caCanonicalMycertWithLegacyMigrationSource() {
        assertEquals("mycert.crt", MitmDomainFronting.CERT_FILE)
        assertEquals("mycert.key", MitmDomainFronting.KEY_FILE)
        // Previous names survive only as the migration/rewrite source.
        assertEquals("zed-mitm-ca.crt", MitmDomainFronting.LEGACY_CERT_FILE)
        assertEquals("zed-mitm-ca.key", MitmDomainFronting.LEGACY_KEY_FILE)
    }
}

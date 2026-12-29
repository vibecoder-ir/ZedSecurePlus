package dev.cluvex.zedsecure

import java.io.File
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v21 MHR relay honesty (A54 log: relay-post 403 HTML fa page,
 * ping logged ok, fetch HTML not JSON, readiness ok despite a
 * local 502). Source-level invariants, grep-style: these paths
 * need a live Google edge + deployment to exercise, so the test
 * pins the exact guards that were missing in v20.
 */
class RegressionV21MhrTest {
    private fun source(relative: String): String {
        var dir: File? = File(System.getProperty("user.dir")).absoluteFile
        while (dir != null) {
            for (candidate in listOf(File(dir, relative), File(dir, "app/$relative"))) {
                if (candidate.isFile) return candidate.readText()
            }
            dir = dir.parentFile
        }
        error("source not found: $relative from ${System.getProperty("user.dir")}")
    }

    private val controller by lazy {
        source("src/main/java/dev/cluvex/zedsecure/core/AppsScriptController.kt")
    }
    private val readiness by lazy {
        source("src/main/java/dev/cluvex/zedsecure/core/TunnelReadiness.kt")
    }

    @Test fun decodeRejects403NotJust5xx() {
        assertFalse(controller.contains("status >= 500"))
        assertTrue(controller.contains("status < 200 || status >= 400"))
        // HTML body on an error status carries the Anyone hint.
        assertTrue(controller.contains("html-not-json hint=deployment access is not public"))
    }

    @Test fun pingParsesJsonAndChecksOkAndError() {
        // v22: MHR ping is a real example.com fetch judged on
        // s/e (no ok/t); Zyrln keeps its tunnel ping ok check.
        val ping = controller.substring(
            controller.indexOf("private fun pingOnce"),
            controller.indexOf("fun testOnce"),
        )
        assertTrue(ping.contains("https://example.com/"))
        assertTrue(ping.contains("""optString("e")"""))
        assertTrue(ping.contains("""optInt("s", 0)"""))
        assertTrue(ping.contains("status !in 200..399"))
        assertTrue(ping.contains("""optBoolean("ok")""")) // Zyrln branch
        // Success summary is built only after those checks.
        assertTrue(ping.indexOf("parseRelayJson(reply)") < ping.indexOf("return \"http="))
    }

    @Test fun sniCandidatesFrontFirstThenPool() {
        assertFalse(controller.contains("nextSni"))
        val candidates = controller.substring(
            controller.indexOf("private fun sniCandidates"),
            controller.indexOf("val isRunning"),
        )
        assertTrue(candidates.contains("listOf(clean.frontDomain) + pool"))
        assertTrue(
            candidates.indexOf("clean.frontDomain") <
                candidates.indexOf("clean.sniRotation"),
        )
    }

    @Test fun frontedRetriesNextSniAndIpOn403HtmlNonJson() {
        // v22 nested retry: all SNI on pinned 216.239.38.120
        // first, then the next IP (no diagonal walk, no 6 cap).
        assertFalse(controller.contains("MAX_FRONTED_ATTEMPTS"))
        assertFalse(controller.contains("attempt % snis.size"))
        assertTrue(
            controller.contains(
                "addresses.flatMap { address -> snis.map { front -> front to address } }",
            ),
        )
        assertTrue(controller.contains("listOf(\"216.239.38.120\", clean.googleIp)"))
        assertTrue(controller.contains("status < 200 || status >= 400 || html || !json"))
        // Redirects are followed by roundTrip, never retried away;
        // the googleusercontent GET re-enters this same loop.
        assertTrue(controller.contains("status !in REDIRECT_STATUSES"))
        // Every attempt logged with sni/ip/status.
        assertTrue(controller.contains("stage=fronted attempt="))
        assertTrue(controller.contains("sni=\$front"))
        assertTrue(controller.contains("ip=\${address.hostAddress} status=\$status"))
        // Exhaustion throws instead of returning the bad body.
        assertTrue(controller.contains("fronted relay request failed after"))
    }

    @Test fun readinessHttpOkIsOptInAndUsedByMhrOnly() {
        assertTrue(readiness.contains("requireHttpOk: Boolean = false"))
        assertTrue(readiness.contains("status != null && status < 400"))
        // Default path unchanged for the other engines.
        assertTrue(readiness.contains("if (!requireHttpOk)"))
        assertTrue(controller.contains("requireHttpOk = true"))
        assertTrue(
            controller.indexOf("requireHttpOk = true") ==
                controller.lastIndexOf("requireHttpOk = true"),
        )
    }
}

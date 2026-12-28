package dev.cluvex.zedsecure.domain.config

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SubscriptionUrlGuardTest {
    @Test
    fun publicHttpsPasses() {
        assertEquals(
            "https://example.com/sub?token=x",
            SubscriptionUrlGuard.validate("https://example.com/sub?token=x"),
        )
        SubscriptionUrlGuard.validate("https://8.8.8.8/sub")
        SubscriptionUrlGuard.validate("https://[2606:4700:4700::1111]/sub")
    }

    @Test
    fun httpRejectedWithClearError() {
        val e = assertThrows(SubscriptionUrlException::class.java) {
            SubscriptionUrlGuard.validate("http://example.com/sub")
        }
        assertTrue(e.message!!.contains("http://"))
    }

    @Test
    fun localAndPrivateHostsRejected() {
        val bad = listOf(
            "https://localhost/sub",
            "https://foo.localhost/sub",
            "https://printer.local/sub",
            "https://127.0.0.1/sub",
            "https://127.1/sub",
            "https://0x7f000001/sub",
            "https://2130706433/sub",
            "https://10.0.0.5/sub",
            "https://172.16.1.1/sub",
            "https://192.168.1.1/sub",
            "https://169.254.1.1/sub",
            "https://100.64.1.1/sub",
            "https://[::1]/sub",
            "https://[fe80::1]/sub",
            "https://[fd00::1]/sub",
            "https://[::ffff:127.0.0.1]/sub",
            "https://user@127.0.0.1/sub",
        )
        for (url in bad) {
            assertThrows(url, SubscriptionUrlException::class.java) {
                SubscriptionUrlGuard.validate(url)
            }
        }
    }

    @Test
    fun redirectHopsValidated() {
        assertEquals(
            "https://example.com/other",
            SubscriptionUrlGuard.resolveRedirect("https://example.com/sub", "/other"),
        )
        assertEquals(
            "https://cdn.example.net/sub",
            SubscriptionUrlGuard.resolveRedirect("https://example.com/sub", "//cdn.example.net/sub"),
        )
        assertThrows(SubscriptionUrlException::class.java) {
            SubscriptionUrlGuard.resolveRedirect("https://example.com/sub", "https://127.0.0.1/admin")
        }
        assertThrows(SubscriptionUrlException::class.java) {
            SubscriptionUrlGuard.resolveRedirect("https://example.com/sub", "http://example.com/sub")
        }
    }
}

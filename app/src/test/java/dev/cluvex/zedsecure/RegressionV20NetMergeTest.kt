package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.core.LogBus
import dev.cluvex.zedsecure.core.LogSource
import dev.cluvex.zedsecure.domain.config.NetMergeConfig
import dev.cluvex.zedsecure.domain.config.NetMergeWeights
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v20 net-merge fixes from the v18 phone verdict: both network
 * icons up but share Wi-Fi 0% / mobile 100% (with a literal double
 * percent), no IP/ISP lines, no NetMerge lines in the exported
 * log, and DNS deadlock (`cloudflare-dns.com` deadline exceeded +
 * `lookup chatgpt.com: no such host`) because a proxy dialing via
 * a fragment/serverless freedom dialer was skipped as "already
 * dials via X" and that dialer was excluded as non-proxy — so
 * nothing was steered through the balancer at all.
 */
class RegressionV20NetMergeTest {

    /** Serverless-shaped: proxy WS to a front domain, dialing via
     *  a masked freedom `direct` outbound (finalmask). */
    private val serverless = """
        {"log":{"logLevel":"warning"},
         "dns":{"tag":"dns","servers":["https://cloudflare-dns.com/dns-query"]},
         "inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":10808}],
         "outbounds":[
           {"tag":"proxy","protocol":"vless",
            "settings":{"address":"chatgpt.com","port":443},
            "streamSettings":{"network":"ws","security":"tls",
              "sockopt":{"dialerProxy":"direct"}}},
           {"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"UseIP"},
            "streamSettings":{"finalmask":{"tcp":[{"type":"fragment"}]}}},
           {"tag":"block","protocol":"blackhole","settings":{}},
           {"tag":"dns-out","protocol":"dns"}
         ],
         "routing":{"rules":[
           {"type":"field","inboundTag":["dns"],"outboundTag":"proxy"},
           {"type":"field","domain":["geosite:ir"],"outboundTag":"direct"}
         ]}}
    """.trimIndent()

    @Test fun serverlessFreedomDialerIsClonedAndSteered() {
        val result = NetMergeConfig.applyXray(serverless, 18080)
        assertTrue(result.wired)
        assertEquals(listOf("proxy", "zed-netmerge-direct"), result.applied)
        val out = result.json
        // proxy -> cloned dialer -> balancer; original direct kept
        // for routing, unsteered, finalmask preserved on the clone.
        assertTrue(out.contains("\"dialerProxy\":\"zed-netmerge-dialer-direct\""))
        assertTrue(out.contains("\"tag\":\"zed-netmerge-dialer-direct\""))
        assertTrue(out.contains("\"dialerProxy\":\"zed-netmerge\""))
        assertEquals(1, out.split("\"tag\":\"direct\"").size - 1) // one original direct
        assertTrue(out.contains("finalmask"))
        // Domain handed to the balancer (resolved on the pinned
        // physical network), never pre-resolved via the DNS module:
        // that pre-resolution is the deadlock loop.
        assertTrue(out.split("\"domainStrategy\":\"AsIs\"").size - 1 >= 2)
        // Balancer is the last outbound (never Xray's default, so
        // the DNS module keeps routing to proxy, not the balancer).
        assertTrue(out.lastIndexOf("\"tag\":\"zed-netmerge\"") > out.lastIndexOf("\"tag\":\"dns-out\""))
        assertTrue(out.contains("\"udp\":true"))
    }

    @Test fun fragmentDialerIsClonedAndSteered() {
        val xray = """
            {"outbounds":[
              {"tag":"proxy","protocol":"vless","settings":{"address":"example.com","port":443},
               "streamSettings":{"network":"tcp","security":"tls","sockopt":{"dialerProxy":"fragment"}}},
              {"tag":"fragment","protocol":"freedom",
               "settings":{"fragment":{"packets":"tlshello","length":"10-20"}}},
              {"tag":"direct","protocol":"freedom","settings":{}}
            ],"routing":{"rules":[]}}
        """.trimIndent()
        val result = NetMergeConfig.applyXray(xray, 18080)
        assertTrue(result.wired)
        assertEquals(listOf("proxy", "zed-netmerge-direct"), result.applied)
        assertTrue(result.json.contains("\"dialerProxy\":\"zed-netmerge-dialer\""))
        assertTrue(result.json.contains("\"packets\":\"tlshello\""))
        // Original fragment outbound still present, unsteered.
        assertTrue(result.json.contains("\"tag\":\"fragment\""))
    }

    @Test fun reapplyUpdatesBalancerPortAndStaysWired() {
        val once = NetMergeConfig.applyXray(serverless, 18080)
        val twice = NetMergeConfig.applyXray(once.json, 19090)
        assertTrue(twice.wired)
        assertTrue(twice.json.contains("\"port\":19090"))
        assertFalse(twice.json.contains("\"port\":18080"))
        // No duplicate balancer/clone outbounds pile up.
        assertEquals(1, twice.json.split("\"tag\":\"zed-netmerge\"").size - 1)
        assertEquals(1, twice.json.split("\"tag\":\"zed-netmerge-dialer-direct\"").size - 1)
    }

    @Test fun xrayWireguardIsNotFakedAsMerged() {
        val wg = """
            {"outbounds":[
              {"tag":"proxy","protocol":"wireguard","settings":{"secretKey":"x","peers":[]}},
              {"tag":"direct","protocol":"freedom","settings":{}}
            ],"routing":{"rules":[]}}
        """.trimIndent()
        val result = NetMergeConfig.applyXray(wg, 18080)
        // WireGuard itself is never claimed merged; since v31 the
        // direct clone still steers, so the result is wired for
        // direct traffic only.
        assertFalse(result.applied.contains("proxy"))
        assertEquals(listOf("zed-netmerge-direct"), result.applied)
        assertTrue(result.skipped.any { it.contains("wireguard") })
    }

    @Test fun singBoxDirectDetourIsClonedAndSteered() {
        val singBox = """
            {"outbounds":[
              {"type":"vless","tag":"proxy","server":"example.com","server_port":443,
               "detour":"direct","tls":{"enabled":true,"fragment":true}},
              {"type":"direct","tag":"direct"},
              {"type":"block","tag":"block"}
            ],"route":{"final":"proxy"}}
        """.trimIndent()
        val result = NetMergeConfig.applySingBox(singBox, 18080)
        assertTrue(result.wired)
        assertEquals(listOf("proxy", "zed-netmerge-direct"), result.applied)
        assertTrue(result.json.contains("\"detour\":\"zed-netmerge-dialer\""))
        assertTrue(result.json.contains("\"tag\":\"zed-netmerge-dialer\""))
        assertTrue(result.json.contains("\"detour\":\"zed-netmerge\""))
        // Balancer last, route final untouched.
        assertTrue(result.json.lastIndexOf("\"tag\":\"zed-netmerge\"") >
            result.json.lastIndexOf("\"tag\":\"block\""))
        assertTrue(result.json.contains("\"final\":\"proxy\""))
    }

    @Test fun sharesNeverZeroForPresentNetworkAndSumTo100() {
        // The v18 card: Wi-Fi bandwidth unknown/0 beside a huge
        // cellular estimate showed 0/100.
        val shares = NetMergeWeights.shares(listOf(0, 150_000), false)
        assertEquals(100, shares.sum())
        assertTrue(shares[0] >= NetMergeWeights.MIN_SHARE_PERCENT)
        assertTrue(shares[1] <= 100 - NetMergeWeights.MIN_SHARE_PERCENT)
        // Pick probability matches the displayed share floor.
        assertEquals(1, NetMergeWeights.pick(listOf(0, 150_000), false, 0.5))
        assertEquals(0, NetMergeWeights.pick(listOf(0, 150_000), false, 0.05))
        // Sane ratios are unchanged; rounding sums to exactly 100.
        assertEquals(listOf(75, 25), NetMergeWeights.shares(listOf(30_000, 10_000), false))
        assertEquals(100, NetMergeWeights.shares(listOf(1, 1, 1), true).sum())
        assertEquals(listOf(100), NetMergeWeights.shares(listOf(5_000), false))
    }

    @Test fun measuredSharesFromBytesBothNetworks() {
        assertEquals(listOf(0, 0), NetMergeWeights.measuredShares(listOf(0, 0)))
        assertEquals(listOf(75, 25), NetMergeWeights.measuredShares(listOf(3_000, 1_000)))
        assertEquals(100, NetMergeWeights.measuredShares(listOf(1, 2, 3)).sum())
    }

    @Test fun netMergeLogsAreFirstClassAndExported() {
        assertEquals(LogSource.NetMerge, LogBus.sourceOfTag("NetMerge"))
        LogBus.clear()
        try {
            LogBus.append("I/NetMerge: stage=pick net=wifi share=50% dstPort=443 attempt=0 picks=1")
            LogBus.append("I/NetMerge: stage=stats wifi[picks=1 up=10 down=20 measuredShare=40%]")
            LogBus.append("I/NetMerge: stage=probe net=cellular ip=203.0.113.7 isp=Example ms=120")
            LogBus.log(LogSource.Xray, 'E', "dial tcp: lookup example.com: no such host")
            val rendered = LogBus.entries.value.map { LogBus.render(it) }
            assertTrue(rendered.any { it.contains("I/NetMerge: stage=pick") })
            assertTrue(rendered.any { it.contains("stage=stats") })
            assertTrue(rendered.any { it.contains("stage=probe") })
            // Exporting from the default Xray tab must still carry
            // the NetMerge lines (v18 export had none).
            val exported = LogBus.exportEntries(LogSource.Xray)
            assertEquals(3, exported.count { it.source == LogSource.NetMerge })
            assertEquals(1, exported.count { it.source == LogSource.Xray })
        } finally {
            LogBus.clear()
        }
    }
}

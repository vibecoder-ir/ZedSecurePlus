package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.domain.config.NetMergeConfig
import dev.cluvex.zedsecure.domain.config.NetMergeWeights
import dev.cluvex.zedsecure.domain.model.AppSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v18: net-merge per-connection load balancing (not bonding).
 * Toggle off must be byte-identical; toggle on steers only the
 * outbounds that dial the physical network themselves.
 */
class RegressionV18Test {
    private val xray = """
        {"log":{"logLevel":"warning"},
         "inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":10808}],
         "outbounds":[
           {"tag":"proxy","protocol":"vless","settings":{"address":"example.com","port":443},
            "streamSettings":{"network":"tcp","security":"tls"},
            "mux":{"enabled":true,"concurrency":8}},
           {"tag":"proxy@0","protocol":"trojan","settings":{"address":"a.example.com","port":443}},
           {"tag":"direct","protocol":"freedom","settings":{}},
           {"tag":"block","protocol":"blackhole","settings":{}},
           {"tag":"dns-out","protocol":"dns"},
           {"tag":"fragment","protocol":"freedom","settings":{"fragment":{"packets":"tlshello"}}},
           {"tag":"out-profile_lane1","protocol":"vless","settings":{"address":"lane.example.com","port":443}},
           {"tag":"chain-hop","protocol":"vless","settings":{"address":"hop.example.com","port":443},
            "streamSettings":{"sockopt":{"dialerProxy":"proxy"}}}
         ],
         "routing":{"rules":[]}}
    """.trimIndent()

    @Test fun toggleOffByteIdentical() {
        assertEquals(xray, NetMergeConfig.applyXray(xray, 0).json)
        assertEquals(xray, NetMergeConfig.applyXray(xray, -1).json)
        assertEquals(xray, NetMergeConfig.applySingBox(xray, 0).json)
        assertFalse(AppSettings().netMergeEnabled)
        assertFalse(AppSettings().netMergeSplitEvenly)
    }

    @Test fun xrayDialerProxyInjection() {
        val result = NetMergeConfig.applyXray(xray, 18080)
        assertTrue(result.wired)
        assertEquals(listOf("proxy", "proxy@0", "zed-netmerge-direct"), result.applied)
        assertEquals(1, result.muxStripped)
        val out = result.json
        // Balancer outbound present, loopback socks on our port.
        assertTrue(out.contains("\"tag\":\"zed-netmerge\""))
        assertTrue(out.contains("\"protocol\":\"socks\""))
        assertTrue(out.contains("\"port\":18080"))
        // The two proxies plus the v31 direct clone dial through it.
        assertEquals(3, out.split("\"dialerProxy\":\"zed-netmerge\"").size - 1)
        // Mux stripped so streams can spread across networks.
        assertFalse(out.contains("\"mux\""))
        // Lane and already-chained hop untouched.
        assertTrue(result.skipped.any { it.startsWith("out-profile_lane1") })
        assertTrue(result.skipped.any { it.startsWith("chain-hop") })
        // Original direct/block/dns/fragment never steered
        // themselves (v31 steers a direct CLONE instead).
        assertFalse(result.applied.any { it in setOf("direct", "block", "dns-out", "fragment") })
    }

    @Test fun xrayIdempotentAndRawUnparseableUntouched() {
        val once = NetMergeConfig.applyXray(xray, 18080)
        val twice = NetMergeConfig.applyXray(once.json, 18081)
        // Second pass: wiring is kept and the balancer port is
        // refreshed, without duplicating clones.
        assertTrue(twice.wired)
        assertTrue(twice.json.contains("\"port\":18081"))
        assertEquals(
            1,
            twice.json.split("\"tag\":\"zed-netmerge-direct\"").size - 1,
        )
        val garbage = "not json"
        assertEquals(garbage, NetMergeConfig.applyXray(garbage, 18080).json)
        assertFalse(NetMergeConfig.applyXray(garbage, 18080).wired)
    }

    @Test fun singBoxDetourInjection() {
        val singBox = """
            {"inbounds":[{"type":"tun","tag":"zed-tun"}],
             "outbounds":[
               {"type":"vless","tag":"proxy","server":"example.com","server_port":443,
                "multiplex":{"enabled":true,"protocol":"h2mux"}},
               {"type":"direct","tag":"direct"},
               {"type":"socks","tag":"app-lane1","server":"127.0.0.1","server_port":24100},
               {"type":"trojan","tag":"chained","server":"hop.example.com","server_port":443,
                "detour":"proxy"}
             ],
             "endpoints":[
               {"type":"wireguard","tag":"wg","address":["10.0.0.2/32"]}
             ],
             "route":{"final":"proxy"}}
        """.trimIndent()
        val result = NetMergeConfig.applySingBox(singBox, 18080)
        assertTrue(result.wired)
        assertEquals(listOf("proxy", "wg", "zed-netmerge-direct"), result.applied)
        assertEquals(1, result.muxStripped)
        assertEquals(3, result.json.split("\"detour\":\"zed-netmerge\"").size - 1)
        assertTrue(result.json.contains("\"server_port\":18080"))
        assertFalse(result.json.contains("\"multiplex\""))
        assertTrue(result.skipped.any { it.startsWith("app-lane1") })
        assertTrue(result.skipped.any { it.startsWith("chained") })
    }

    @Test fun weightedPickAndShares() {
        // 30 Mbps wifi vs 10 Mbps cellular -> ~75/25.
        assertEquals(listOf(75, 25), NetMergeWeights.shares(listOf(30_000, 10_000), false))
        assertEquals(listOf(50, 50), NetMergeWeights.shares(listOf(30_000, 10_000), true))
        // Unknown bandwidth still gets the floor share, never zero.
        assertTrue(NetMergeWeights.shares(listOf(0, 10_000), false)[0] > 0)
        assertEquals(0, NetMergeWeights.pick(listOf(30_000, 10_000), false, 0.0))
        assertEquals(0, NetMergeWeights.pick(listOf(30_000, 10_000), false, 0.74))
        assertEquals(1, NetMergeWeights.pick(listOf(30_000, 10_000), false, 0.76))
        assertEquals(1, NetMergeWeights.pick(listOf(30_000, 10_000), true, 0.51))
        assertEquals(0, NetMergeWeights.pick(listOf(5_000), false, 0.99))
    }
}

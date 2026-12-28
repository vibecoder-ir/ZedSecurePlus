package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.core.LogBus
import dev.cluvex.zedsecure.data.assets.GeoAssets
import dev.cluvex.zedsecure.domain.config.LocalProxyAuth
import dev.cluvex.zedsecure.domain.config.PerAppFront
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AuditFixesTest {

    @Test
    fun customAssetNamesAreAdditive() {
        assertEquals("mygeo.dat", GeoAssets.sanitizeCustomName("mygeo.dat"))
        assertNull(GeoAssets.sanitizeCustomName("geoip.dat"))
        assertNull(GeoAssets.sanitizeCustomName("../geosite.dat"))
        assertEquals("a.dat", GeoAssets.sanitizeCustomName("a..dat"))
        assertEquals("notes.txt.dat", GeoAssets.sanitizeCustomName("notes.txt"))
        // A geoip pick is renamed, never replacing the real geoip.dat.
        assertEquals("my-geoip.dat", GeoAssets.suggestedCustomName("geoip.dat", emptySet()))
        assertEquals("my-geosite.dat", GeoAssets.suggestedCustomName("GEOSITE.DAT", emptySet()))
        // Collision gets a fresh name instead of overwriting.
        assertEquals(
            "mygeo-2.dat",
            GeoAssets.suggestedCustomName("mygeo.dat", setOf("mygeo.dat")),
        )
        assertEquals(
            "mygeo-3.dat",
            GeoAssets.suggestedCustomName("mygeo.dat", setOf("mygeo.dat", "mygeo-2.dat")),
        )
    }

    @Test
    fun allLoopbackXrayInboundsGetAuth() {
        val json = """{"inbounds":[
            {"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":10808,"settings":{"auth":"noauth"}},
            {"tag":"app-in-x","protocol":"socks","listen":"127.0.0.1","port":24100,"settings":{"auth":"noauth"}},
            {"tag":"http-in","protocol":"http","listen":"127.0.0.1","port":10809,"settings":{}},
            {"tag":"lan","protocol":"socks","listen":"0.0.0.0","port":10880,"settings":{"auth":"password","accounts":[{"user":"lan","pass":"lan"}]}}
        ]}"""
        val out = LocalProxyAuth.secureXray(json, LocalProxyAuth.Credentials("u1", "p1"))
        assertEquals(3, Regex("\"user\":\"u1\"").findAll(out).count())
        assertTrue(out.contains("\"user\":\"lan\""))
        assertFalse(out.contains("noauth"))
    }

    @Test
    fun allLoopbackSingBoxInboundsGetAuth() {
        val json = """{"inbounds":[
            {"type":"tun","tag":"tun-in"},
            {"type":"socks","tag":"zed-local","listen":"127.0.0.1","listen_port":10808},
            {"type":"http","tag":"imported","listen":"127.0.0.1","listen_port":18080},
            {"type":"socks","tag":"zed-lan-socks","listen":"0.0.0.0","listen_port":10880,"users":[{"username":"lan","password":"lan"}]}
        ]}"""
        val out = LocalProxyAuth.secureSingBox(json, LocalProxyAuth.Credentials("u1", "p1"))
        assertEquals(2, Regex("\"username\":\"u1\"").findAll(out).count())
        assertTrue(out.contains("\"username\":\"lan\""))
    }

    @Test
    fun logRedaction() {
        val line = LogBus.clean(
            "connect uuid=123e4567-e89b-12d3-a456-426614174000 password=hunter2 " +
                "url=https://user:pass@example.com/x token: abc123",
        )
        assertFalse(line.contains("123e4567"))
        assertFalse(line.contains("hunter2"))
        assertFalse(line.contains("user:pass"))
        assertFalse(line.contains("abc123"))
    }

    @Test
    fun perAppLanePlanning() {
        val assignments = mapOf("com.a" to "p1", "com.b" to "p1", "com.c" to "p2", "" to "p3")
        val lanes = PerAppFront.lanes(assignments)
        assertEquals(2, lanes.size)
        assertEquals(listOf("com.a", "com.b"), lanes.first { it.profileId == "p1" }.packages)
        // Deterministic ports: same assignment set, same ports, every
        // rebuild (planner, CMD_START, network swap) — and no two
        // lanes share a port.
        assertEquals(lanes, PerAppFront.lanes(assignments))
        assertEquals(lanes.size, lanes.map { it.xrayPort }.distinct().size)
        lanes.forEach {
            assertTrue(it.xrayPort in PerAppFront.LANE_PORT_BASE until
                PerAppFront.LANE_PORT_BASE + PerAppFront.LANE_PORT_SPAN)
        }
        assertEquals(
            PerAppFront.lanePort("p2"),
            lanes.first { it.profileId == "p2" }.xrayPort,
        )
    }
}

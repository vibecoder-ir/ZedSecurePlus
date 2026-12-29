package dev.cluvex.zedsecure.domain.config

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ConfigAppAssignmentsTest {

    private val assignments = mapOf(
        "org.telegram.messenger" to "profile-a",
        "com.instagram.android" to "profile-b",
        "com.google.android.youtube" to "profile-a",
    )

    @Test
    fun appsForAndCountForOnlyThatProfile() {
        assertEquals(
            setOf("org.telegram.messenger", "com.google.android.youtube"),
            ConfigAppAssignments.appsFor(assignments, "profile-a"),
        )
        assertEquals(setOf("com.instagram.android"), ConfigAppAssignments.appsFor(assignments, "profile-b"))
        assertEquals(emptySet<String>(), ConfigAppAssignments.appsFor(assignments, "profile-c"))
        assertEquals(2, ConfigAppAssignments.countFor(assignments, "profile-a"))
        assertEquals(1, ConfigAppAssignments.countFor(assignments, "profile-b"))
        assertEquals(0, ConfigAppAssignments.countFor(assignments, "profile-c"))
        assertEquals(0, ConfigAppAssignments.countFor(emptyMap(), "profile-a"))
    }

    @Test
    fun toggleAssignsUnassignedApp() {
        val next = ConfigAppAssignments.toggle(assignments, "com.whatsapp", "profile-a")
        assertEquals("profile-a", next["com.whatsapp"])
        assertEquals(assignments.size + 1, next.size)
        // The original map is untouched (settings copy semantics).
        assertFalse("com.whatsapp" in assignments)
    }

    @Test
    fun toggleUnassignsAppAlreadyOnThisConfig() {
        val next = ConfigAppAssignments.toggle(assignments, "org.telegram.messenger", "profile-a")
        assertNull(next["org.telegram.messenger"])
        assertEquals(setOf("com.google.android.youtube"), ConfigAppAssignments.appsFor(next, "profile-a"))
        // Other configs keep their apps.
        assertEquals("profile-b", next["com.instagram.android"])
    }

    @Test
    fun toggleMovesAppFromAnotherConfig() {
        val next = ConfigAppAssignments.toggle(assignments, "com.instagram.android", "profile-a")
        assertEquals("profile-a", next["com.instagram.android"])
        assertEquals(0, ConfigAppAssignments.countFor(next, "profile-b"))
        assertEquals(3, ConfigAppAssignments.countFor(next, "profile-a"))
        // Moving never duplicates the package.
        assertEquals(assignments.size, next.size)
    }

    @Test
    fun toggleTwiceRestoresOriginal() {
        val moved = ConfigAppAssignments.toggle(assignments, "com.whatsapp", "profile-b")
        val back = ConfigAppAssignments.toggle(moved, "com.whatsapp", "profile-b")
        assertEquals(assignments, back)
    }

    @Test
    fun isAssignedAndOtherProfileId() {
        assertTrue(ConfigAppAssignments.isAssigned(assignments, "org.telegram.messenger", "profile-a"))
        assertFalse(ConfigAppAssignments.isAssigned(assignments, "org.telegram.messenger", "profile-b"))
        assertFalse(ConfigAppAssignments.isAssigned(assignments, "com.whatsapp", "profile-a"))

        assertEquals(
            "profile-b",
            ConfigAppAssignments.otherProfileId(assignments, "com.instagram.android", "profile-a"),
        )
        // Already here / unassigned: no "other config" subtitle.
        assertNull(ConfigAppAssignments.otherProfileId(assignments, "org.telegram.messenger", "profile-a"))
        assertNull(ConfigAppAssignments.otherProfileId(assignments, "com.whatsapp", "profile-a"))
    }

    @Test
    fun blankIdsNeverWriteJunk() {
        assertEquals(assignments, ConfigAppAssignments.toggle(assignments, "", "profile-a"))
        assertEquals(assignments, ConfigAppAssignments.toggle(assignments, "  ", "profile-a"))
        assertEquals(assignments, ConfigAppAssignments.toggle(assignments, "com.whatsapp", ""))
        assertEquals(emptySet<String>(), ConfigAppAssignments.appsFor(assignments, ""))
        assertEquals(0, ConfigAppAssignments.countFor(assignments, ""))
        assertFalse(ConfigAppAssignments.isAssigned(assignments, "org.telegram.messenger", ""))
    }
}

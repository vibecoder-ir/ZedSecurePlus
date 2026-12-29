package dev.cluvex.zedsecure.domain.config

/**
 * Config-side view of the per-app assignments
 * ([dev.cluvex.zedsecure.domain.model.AppSettings.perAppAssignments],
 * package name -> profile id).
 *
 * The per-app screen edits the same map from the app side ("which
 * config does this app use?"); the config-side picker edits it from
 * the config side ("which apps use this config?"). Both write the
 * one persisted map, so the two views are always in sync and the
 * existing StartPlanner lanes pick the result up unchanged.
 *
 * Pure logic only, so the assign / move / remove rules are
 * unit-testable off-device.
 */
object ConfigAppAssignments {

    /** Packages assigned to [profileId], in map order. */
    fun appsFor(assignments: Map<String, String>, profileId: String): Set<String> {
        if (profileId.isBlank()) return emptySet()
        return assignments.entries
            .filter { it.value == profileId }
            .mapTo(LinkedHashSet()) { it.key }
    }

    /** How many packages are assigned to [profileId]. */
    fun countFor(assignments: Map<String, String>, profileId: String): Int {
        if (profileId.isBlank()) return 0
        return assignments.values.count { it == profileId }
    }

    /** True when [packageName] is assigned to [profileId]. */
    fun isAssigned(
        assignments: Map<String, String>,
        packageName: String,
        profileId: String,
    ): Boolean = profileId.isNotBlank() && assignments[packageName] == profileId

    /**
     * The other profile [packageName] is assigned to, or null when it
     * is unassigned or already assigned to [profileId]. The picker
     * shows this as the row subtitle so checking the box never
     * silently steals an app from another config.
     */
    fun otherProfileId(
        assignments: Map<String, String>,
        packageName: String,
        profileId: String,
    ): String? = assignments[packageName]?.takeIf { it != profileId }

    /**
     * Checkbox toggle for the config-side picker:
     * - assigned to [profileId] -> unassign (back to the main config);
     * - unassigned or assigned to another profile -> assign to
     *   [profileId], moving it off the other config (one app, one
     *   lane — the map holds a single profile per package).
     *
     * Blank package / profile ids are ignored so a bad row can never
     * write a junk entry into the persisted map.
     */
    fun toggle(
        assignments: Map<String, String>,
        packageName: String,
        profileId: String,
    ): Map<String, String> {
        if (packageName.isBlank() || profileId.isBlank()) return assignments
        return if (assignments[packageName] == profileId) {
            assignments - packageName
        } else {
            assignments + (packageName to profileId)
        }
    }
}

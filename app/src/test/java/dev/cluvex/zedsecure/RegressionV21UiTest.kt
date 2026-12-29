package dev.cluvex.zedsecure

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v21 UI invariants (source-level, no Compose runtime):
 * 1. Per-app lazy-lane long hint is collapsed by default behind an
 *    info toggle; title+Switch and lane state/action chips stay
 *    visible, search + app list are not pushed below the hint.
 * 2. MHR CA controls sit near the top of the Apps Script sheet
 *    (after title/name, before mode/network), with an
 *    errorContainer warning surface when the CA is not installed;
 *    the MITM sheet keeps the plain (non-prominent) controls.
 */
class RegressionV21UiTest {

    /** Repo file by path relative to repo root, from any module cwd. */
    private fun repoFile(relative: String): String {
        var dir: File? = File("").absoluteFile
        while (dir != null) {
            val candidate = File(dir, relative)
            if (candidate.isFile) return candidate.readText()
            dir = dir.parentFile
        }
        error("not found from ${File("").absolutePath}: $relative")
    }

    private val perApp by lazy {
        repoFile(
            "shared/src/commonMain/kotlin/dev/cluvex/zedsecure/" +
                "ui/settings/PerAppProxyScreen.kt",
        )
    }
    private val relay by lazy {
        repoFile(
            "shared/src/commonMain/kotlin/dev/cluvex/zedsecure/" +
                "ui/servers/RelaySheets.kt",
        )
    }
    private val stringsEn by lazy {
        repoFile("shared/src/commonMain/composeResources/values/strings.xml")
    }
    private val stringsFa by lazy {
        repoFile("shared/src/commonMain/composeResources/values-fa/strings.xml")
    }

    @Test fun lazyHintCollapsedByDefaultBehindToggle() {
        // rememberSaveable, default false.
        assertTrue(
            perApp.contains(
                "var lazyInfoExpanded by rememberSaveable { mutableStateOf(false) }",
            ),
        )
        // Toggle flips it and swaps show/hide labels.
        assertTrue(perApp.contains("lazyInfoExpanded = !lazyInfoExpanded"))
        assertTrue(perApp.contains("Res.string.per_app_lazy_info_show"))
        assertTrue(perApp.contains("Res.string.per_app_lazy_info_hide"))
        // The long hint is rendered only inside the expanded branch,
        // exactly once.
        assertEquals(1, perApp.split("per_app_lazy_lanes_hint").size - 1)
        val guard = perApp.indexOf("if (lazyInfoExpanded)")
        val hint = perApp.indexOf("per_app_lazy_lanes_hint")
        assertTrue("hint must be guarded by lazyInfoExpanded", guard in 0 until hint)
        // Title stays outside/before the toggle; lane state + action
        // chips are after the hint block but NOT inside the guard:
        // they follow the closing of the expanded branch and precede
        // the Switch, so they remain visible while collapsed.
        val title = perApp.indexOf("per_app_lazy_lanes)")
        val toggle = perApp.indexOf("per_app_lazy_info_show")
        val laneState = perApp.indexOf("per_app_lane_state")
        val laneAction = perApp.indexOf("PerAppLaneState.requestToggle")
        val switch = perApp.indexOf("checked = settings.perAppLazyLaneEngines")
        assertTrue(title in 0 until toggle)
        assertTrue(hint < laneState && laneState < laneAction && laneAction < switch)
        // Search field comes after the whole lazy row (reachable
        // without scrolling past the long hint when collapsed).
        assertTrue(switch < perApp.indexOf("per_app_search"))
    }

    @Test fun lazyInfoStringsExistInEnAndFa() {
        for (name in listOf("per_app_lazy_info_show", "per_app_lazy_info_hide")) {
            assertTrue("en missing $name", stringsEn.contains("name=\"$name\""))
            assertTrue("fa missing $name", stringsFa.contains("name=\"$name\""))
        }
    }

    @Test fun mhrCaNearTopOfAppsScriptSheet() {
        val sheet = relay.substring(
            relay.indexOf("fun AppsScriptSheet"),
            relay.indexOf("fun MitmSheet"),
        )
        // Exactly one MHR CA block in the sheet (moved, not copied).
        assertEquals(1, sheet.split("PersonalCaControls(PersonalCaKind.MHR").size - 1)
        assertEquals(1, sheet.split("mhr_ca_title").size - 1)
        val nameField = sheet.indexOf("RelayField(name, Res.string.manual_remark)")
        val caTitle = sheet.indexOf("mhr_ca_title")
        val caControls = sheet.indexOf("PersonalCaControls(PersonalCaKind.MHR")
        val importField = sheet.indexOf("apps_script_import_json")
        val modePicker = sheet.indexOf("apps_script_mode)")
        val mhrMode = sheet.indexOf("Res.string.mhr_mode)")
        val mhrNetwork = sheet.indexOf("Res.string.mhr_network")
        val save = sheet.indexOf("action_save")
        // After title/name, before import/mode/network/save.
        assertTrue(nameField in 0 until caTitle)
        assertTrue(caTitle < caControls && caControls < importField)
        assertTrue(caControls < modePicker && caControls < mhrMode)
        assertTrue(caControls < mhrNetwork && caControls < save)
        // Visibility condition unchanged: MHR kind, or non-tunnel
        // (fetch/auto) Zyrln — auto can fall back to fetch.
        assertTrue(
            sheet.contains(
                "kind == AppsScriptProfile.KIND_MASTER_HTTP_RELAY || " +
                    "mode != AppsScriptProfile.MODE_TUNNEL",
            ),
        )
        // Prominent warning opted in for MHR only.
        assertTrue(sheet.contains("prominentWarning = true"))
    }

    @Test fun mitmSheetUnchangedPlainCaControls() {
        val mitm = relay.substring(
            relay.indexOf("fun MitmSheet"),
            relay.indexOf("private fun PersonalCaControls"),
        )
        assertTrue(mitm.contains("PersonalCaControls(PersonalCaKind.MITM)"))
        assertTrue(!mitm.contains("prominentWarning"))
        assertTrue(!mitm.contains("errorContainer"))
    }

    @Test fun warningSurfaceOnlyWhenNotInstalled() {
        val controls = relay.substring(relay.indexOf("private fun PersonalCaControls"))
        assertTrue(
            controls.contains(
                "val warnNotInstalled = prominentWarning && info.installed != true",
            ),
        )
        assertTrue(controls.contains("if (warnNotInstalled)"))
        assertTrue(controls.contains("color = MaterialTheme.colorScheme.errorContainer"))
        assertTrue(controls.contains("Res.string.mhr_ca_not_ready_warning"))
        assertTrue(controls.contains("onErrorContainer = true"))
        assertTrue(controls.contains("onErrorContainer = false"))
        // Installed state still renders the plain status (primary).
        assertTrue(controls.contains("ca_status_installed"))
        assertTrue(controls.contains("ca_status_not_installed"))
    }

    @Test fun mhrCaWarningStringExistsInEnAndFa() {
        assertTrue(stringsEn.contains("name=\"mhr_ca_not_ready_warning\""))
        assertTrue(stringsFa.contains("name=\"mhr_ca_not_ready_warning\""))
    }
}

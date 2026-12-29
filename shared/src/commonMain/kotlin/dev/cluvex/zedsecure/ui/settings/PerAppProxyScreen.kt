@file:OptIn(androidx.compose.material3.ExperimentalMaterial3ExpressiveApi::class)

package dev.cluvex.zedsecure.ui.settings

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.calculateBottomPadding
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.TextButton
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ContainedLoadingIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalLayoutDirection
import kotlinx.coroutines.IO
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import coil3.compose.AsyncImage
import coil3.compose.LocalPlatformContext
import coil3.request.ImageRequest
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.domain.model.AppSettings
import androidx.compose.runtime.collectAsState
import dev.cluvex.zedsecure.core.PerAppLaneState
import dev.cluvex.zedsecure.domain.config.LazyLanePolicy
import dev.cluvex.zedsecure.ui.components.PageBackButton
import dev.cluvex.zedsecure.ui.components.PickerField
import dev.cluvex.zedsecure.ui.platform.InstalledApp
import dev.cluvex.zedsecure.ui.platform.LocalPlatform
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import dev.cluvex.zedsecure.core.LogBus
import dev.cluvex.zedsecure.platform.currentTimeMillis

@Composable
fun PerAppProxyScreen(
    settings: AppSettings,
    contentPadding: PaddingValues,
    onUpdate: ((AppSettings) -> AppSettings) -> Unit,
    modifier: Modifier = Modifier,
    serverTargets: List<PerAppTarget> = emptyList(),
) {
    val platform = LocalPlatform.current
    var query by rememberSaveable { mutableStateOf("") }
    var showSystem by rememberSaveable { mutableStateOf(false) }
    // Long lazy-lane explanation collapsed by default so the
    // search field + app list are reachable immediately (v21).
    var lazyInfoExpanded by rememberSaveable { mutableStateOf(false) }

    if (!platform.supportsPerAppProxy) {
        Column(modifier.fillMaxSize().padding(contentPadding)) {
            PerAppTitleRow()
            Spacer(Modifier.height(8.dp))
            Surface(
                shape = RoundedCornerShape(20.dp),
                color = dev.cluvex.zedsecure.ui.glass.glassSurface(MaterialTheme.colorScheme.surfaceContainerHigh),
                modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp),
            ) {
                Text(
                    stringResource(Res.string.per_app_unsupported),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(16.dp),
                )
            }
        }
        return
    }

    val importFailMsg = stringResource(Res.string.per_app_import_failed)
    val exportOkMsg = stringResource(Res.string.per_app_export_ok)

    var imported by remember { mutableStateOf<Int?>(null) }
    imported?.let { count ->
        val msg = stringResource(Res.string.per_app_import_ok, count)
        LaunchedEffect(count) {
            platform.toast(msg)
            imported = null
        }
    }

    val scope = rememberCoroutineScope()

    // Never an eternal spinner: a slow/failed PackageManager read
    // lands in an error state with retry (v13 A54: list never came).
    var appsReload by remember { mutableStateOf(0) }
    var appsState by remember { mutableStateOf<AppsLoadState>(AppsLoadState.Loading) }
    LaunchedEffect(appsReload) {
        appsState = AppsLoadState.Loading
        val startedAt = currentTimeMillis()
        val loaded = withTimeoutOrNull(APPS_LOAD_TIMEOUT_MS) {
            withContext(Dispatchers.IO) {
                runCatching { platform.installedApps() }.getOrNull()
            }
        }
        val elapsedMs = currentTimeMillis() - startedAt
        if (loaded.isNullOrEmpty()) {
            LogBus.append("W/PerApp: apps=0 in ${elapsedMs}ms (timeout or empty)")
            appsState = AppsLoadState.Failed
        } else {
            LogBus.append("I/PerApp: apps=${loaded.size} in ${elapsedMs}ms")
            appsState = AppsLoadState.Ready(loaded)
        }
    }
    val apps = (appsState as? AppsLoadState.Ready)?.apps

    val mode = when {
        !settings.perAppProxyEnabled -> PerAppMode.Off
        settings.perAppBypassMode -> PerAppMode.Exclude
        else -> PerAppMode.Include
    }

    val visible = remember(apps, query, settings.perAppPackages, settings.perAppAssignments, showSystem) {
        val all = apps.orEmpty()
        val known = all.mapTo(HashSet()) { it.packageName }
        val extra = settings.perAppPackages.filter { it !in known }.map { id ->
            InstalledApp(packageName = id, label = id.substringAfterLast('/').substringAfterLast('\\'), isSystem = false)
        }
        val list = all.filter { showSystem || !it.isSystem } + extra
        val filtered = if (query.isBlank()) list else list.filter {
            it.label.contains(query, ignoreCase = true) ||
                it.packageName.contains(query, ignoreCase = true)
        }
        filtered.sortedWith(
            compareByDescending<InstalledApp> { it.packageName in settings.perAppAssignments }
                .thenByDescending { it.packageName in settings.perAppPackages }
                .thenBy { it.label.lowercase() },
        )
    }

    fun setSelection(next: Set<String>) {
        onUpdate { it.copy(perAppPackages = next) }
    }

    val direction = LocalLayoutDirection.current
    Column(
        modifier.fillMaxSize().padding(
            start = contentPadding.calculateStartPadding(direction),
            top = contentPadding.calculateTopPadding(),
            end = contentPadding.calculateEndPadding(direction),
        ),
    ) {
        PerAppTitleRow()
        Spacer(Modifier.height(8.dp))

        Column(
            Modifier.fillMaxWidth().padding(horizontal = 20.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            PickerField(
                label = stringResource(Res.string.per_app_title),
                options = listOf(
                    PerAppMode.Off to stringResource(Res.string.per_app_mode_off),
                    PerAppMode.Include to stringResource(Res.string.per_app_mode_include),
                    PerAppMode.Exclude to stringResource(Res.string.per_app_mode_exclude),
                ),
                selected = mode,
                onSelect = { selected ->
                    onUpdate {
                        it.copy(
                            perAppProxyEnabled = selected != PerAppMode.Off,
                            perAppBypassMode = selected == PerAppMode.Exclude,
                        )
                    }
                },
            )
            // Lazy toggle + lane status in ONE compact card;
            // the long explanation stays collapsed by default.
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = dev.cluvex.zedsecure.ui.glass.glassSurface(MaterialTheme.colorScheme.surfaceContainerHigh),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            stringResource(Res.string.per_app_lazy_lanes),
                            style = MaterialTheme.typography.bodyMedium,
                        )
                        TextButton(
                            onClick = { lazyInfoExpanded = !lazyInfoExpanded },
                            contentPadding = PaddingValues(horizontal = 4.dp, vertical = 0.dp),
                        ) {
                            Text(
                                stringResource(
                                    if (lazyInfoExpanded) {
                                        Res.string.per_app_lazy_info_hide
                                    } else {
                                        Res.string.per_app_lazy_info_show
                                    },
                                ),
                                style = MaterialTheme.typography.labelMedium,
                            )
                        }
                        if (lazyInfoExpanded) {
                            Text(
                                stringResource(Res.string.per_app_lazy_lanes_hint),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        val laneDetails by PerAppLaneState.details.collectAsState()
                        val laneNoSessionMsg = stringResource(Res.string.per_app_lane_no_session)
                        laneDetails.entries.sortedBy { it.key }.forEach { (profileId, detail) ->
                            val state = detail.state
                            // Stored names may carry the MAQUE typo; show MASQUE.
                            val laneName = LazyLanePolicy.fixMasqueTypo(
                                serverTargets.firstOrNull { it.id == profileId }?.name
                                    ?: profileId.take(8),
                            )
                            Text(
                                stringResource(
                                    Res.string.per_app_lane_state,
                                    "$laneName · ${state.name.lowercase()}",
                                ),
                                style = MaterialTheme.typography.bodySmall,
                                color = if (state == LazyLanePolicy.LaneState.Failed) {
                                    MaterialTheme.colorScheme.error
                                } else {
                                    MaterialTheme.colorScheme.primary
                                },
                            )
                            // Why it is waiting/failed — never a bare
                            // eternal "waiting" with no explanation.
                            val reasonRes = when (detail.reason) {
                                LazyLanePolicy.LaneReason.AppNotOpened ->
                                    Res.string.per_app_lane_reason_app_not_opened
                                LazyLanePolicy.LaneReason.NoUsageAccess ->
                                    Res.string.per_app_lane_reason_no_usage
                                LazyLanePolicy.LaneReason.Starting ->
                                    Res.string.per_app_lane_reason_starting
                                LazyLanePolicy.LaneReason.StartFailed ->
                                    Res.string.per_app_lane_reason_failed
                                LazyLanePolicy.LaneReason.StartTimeout ->
                                    Res.string.per_app_lane_reason_timeout
                                LazyLanePolicy.LaneReason.IdleStopped ->
                                    Res.string.per_app_lane_reason_idle
                                LazyLanePolicy.LaneReason.ManualStop ->
                                    Res.string.per_app_lane_reason_manual_stop
                                LazyLanePolicy.LaneReason.Running ->
                                    Res.string.per_app_lane_reason_running
                                LazyLanePolicy.LaneReason.Eager ->
                                    Res.string.per_app_lane_reason_eager
                                LazyLanePolicy.LaneReason.Degraded ->
                                    Res.string.per_app_lane_reason_degraded
                                LazyLanePolicy.LaneReason.None -> null
                            }
                            reasonRes?.let {
                                Text(
                                    stringResource(it),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            // Controllable status: start/retry a waiting,
                            // stopped or failed lane, stop a running one.
                            val actionRes = when (state) {
                                LazyLanePolicy.LaneState.Waiting,
                                LazyLanePolicy.LaneState.Stopped ->
                                    Res.string.per_app_lane_start_now
                                // Degraded is not live-retryable:
                                // fix assignment/main, reconnect.
                                LazyLanePolicy.LaneState.Failed ->
                                    if (detail.reason ==
                                        LazyLanePolicy.LaneReason.Degraded
                                    ) null else Res.string.per_app_lane_retry
                                LazyLanePolicy.LaneState.Running ->
                                    Res.string.per_app_lane_stop
                                LazyLanePolicy.LaneState.Starting,
                                LazyLanePolicy.LaneState.Eager -> null
                            }
                            actionRes?.let { label ->
                                AssistChip(
                                    onClick = {
                                        val ok = PerAppLaneState.requestToggle(profileId)
                                        LogBus.append(
                                            "I/PerApp: manual lane toggle $laneName " +
                                                "($state) applied=$ok",
                                        )
                                        if (!ok) platform.toast(laneNoSessionMsg)
                                    },
                                    label = { Text(stringResource(label)) },
                                )
                            }
                        }
                    }
                    Switch(
                        checked = settings.perAppLazyLaneEngines,
                        onCheckedChange = { next ->
                            // Persist first, then apply live: OFF starts
                            // every waiting engine now; ON resumes
                            // on-demand/idle-stop. No live lazy session
                            // (disconnected/eager) -> applies on reconnect,
                            // said in the log instead of silently decorative.
                            onUpdate { it.copy(perAppLazyLaneEngines = next) }
                            val applied = PerAppLaneState.requestLazyEnabled(next)
                            LogBus.append(
                                "I/PerApp: on-demand toggle -> $next " +
                                    "(persisted, appliedLive=$applied)",
                            )
                        },
                    )
                }
            }
            if (mode == PerAppMode.Include && settings.perAppPackages.isEmpty()) {
                Surface(
                    shape = RoundedCornerShape(18.dp),
                    color = MaterialTheme.colorScheme.errorContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Text(
                            stringResource(Res.string.per_app_include_empty_title),
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                        )
                        Text(
                            stringResource(Res.string.per_app_include_empty_body),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                        )
                    }
                }
            }
            // Sticky search: fixed above the LazyColumn, so it
            // stays reachable while the app list scrolls.
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                label = { Text(stringResource(Res.string.per_app_search)) },
                placeholder = { Text(stringResource(Res.string.per_app_search)) },
                singleLine = true,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth(),
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    stringResource(Res.string.per_app_show_system),
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.weight(1f),
                )
                Switch(checked = showSystem, onCheckedChange = { showSystem = it })
            }
        }

        Spacer(Modifier.height(8.dp))

        if (appsState is AppsLoadState.Loading) {
            Box(Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.TopCenter) {
                ContainedLoadingIndicator()
            }
        } else if (appsState is AppsLoadState.Failed) {
            Column(
                Modifier.weight(1f).fillMaxWidth().padding(horizontal = 20.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    stringResource(Res.string.per_app_apps_failed),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error,
                )
                AssistChip(
                    onClick = { appsReload++ },
                    label = { Text(stringResource(Res.string.per_app_apps_retry)) },
                )
            }
        } else {
            // App list takes every remaining dp (weight) and
            // scrolls under the fixed controls; bottom padding
            // clears the bottom navigation bar.
            LazyColumn(
                Modifier.weight(1f).fillMaxWidth().padding(horizontal = 20.dp),
                contentPadding = PaddingValues(
                    bottom = contentPadding.calculateBottomPadding() + 16.dp,
                ),
                verticalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                item(key = "per-app-actions") {
                    Text(
                        stringResource(Res.string.per_app_selected, settings.perAppPackages.size),
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.padding(bottom = 6.dp),
                    )

                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        AssistChip(
                            onClick = { setSelection(settings.perAppPackages + visible.map { it.packageName }) },
                            label = { Text(stringResource(Res.string.per_app_select_all)) },
                        )
                        AssistChip(
                            onClick = { setSelection(settings.perAppPackages - visible.map { it.packageName }.toSet()) },
                            label = { Text(stringResource(Res.string.per_app_select_none)) },
                        )
                        AssistChip(
                            onClick = {
                                val shown = visible.map { it.packageName }.toSet()
                                val kept = settings.perAppPackages - shown
                                setSelection(kept + shown.filterNot { it in settings.perAppPackages })
                            },
                            label = { Text(stringResource(Res.string.per_app_invert)) },
                        )
                        AssistChip(
                            onClick = {
                                val parsed = platform.readClipboard().orEmpty()
                                    .split('\n', ',')
                                    .map { it.trim() }
                                    .filter { it.isNotEmpty() && (platform.isComputer || it.none(Char::isWhitespace)) }
                                if (parsed.isEmpty()) platform.toast(importFailMsg)
                                else {
                                    setSelection(parsed.toSet())
                                    imported = parsed.size
                                }
                            },
                            label = { Text(stringResource(Res.string.per_app_import)) },
                        )
                        AssistChip(
                            onClick = {
                                platform.copyToClipboard(settings.perAppPackages.sorted().joinToString("\n"))
                                platform.toast(exportOkMsg)
                            },
                            label = { Text(stringResource(Res.string.per_app_export)) },
                        )
                        if (platform.isComputer) {
                            AssistChip(
                                onClick = {
                                    scope.launch {
                                        val picked = platform.pickProgram() ?: return@launch
                                        onUpdate { it.copy(perAppPackages = it.perAppPackages + picked) }
                                    }
                                },
                                label = { Text(stringResource(Res.string.per_app_add_program)) },
                            )
                        }
                    }

                    Text(
                        stringResource(Res.string.per_app_config_hint),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    Text(
                        stringResource(Res.string.per_app_reconnect_hint),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (platform.isComputer) {
                        Text(
                            stringResource(Res.string.per_app_computer_hint),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                }
                items(visible, key = { it.packageName }) { app ->
                    val checked = app.packageName in settings.perAppPackages
                    var picking by remember(app.packageName) { mutableStateOf(false) }
                    val assignedId = settings.perAppAssignments[app.packageName]
                    val assignedName = serverTargets.firstOrNull { it.id == assignedId }?.let { LazyLanePolicy.fixMasqueTypo(it.name) + " (" + it.label + ")" }
                    if (picking) {
                        var configQuery by remember(app.packageName) { mutableStateOf("") }
                        val shownTargets = remember(serverTargets, configQuery) {
                            if (configQuery.isBlank()) serverTargets
                            else serverTargets.filter {
                                it.name.contains(configQuery, ignoreCase = true) ||
                                    it.label.contains(configQuery, ignoreCase = true)
                            }
                        }
                        AlertDialog(
                            onDismissRequest = { picking = false },
                            title = { Text(stringResource(Res.string.per_app_config_pick)) },
                            text = {
                                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedTextField(
                                        value = configQuery,
                                        onValueChange = { configQuery = it },
                                        label = { Text(stringResource(Res.string.per_app_config_search)) },
                                        placeholder = { Text(stringResource(Res.string.per_app_config_search)) },
                                        singleLine = true,
                                        shape = RoundedCornerShape(16.dp),
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                    LazyColumn(Modifier.height(380.dp)) {
                                        item {
                                            TextButton(onClick = {
                                                onUpdate { it.copy(perAppAssignments = it.perAppAssignments - app.packageName) }
                                                picking = false
                                            }) { Text(stringResource(Res.string.per_app_config_default)) }
                                        }
                                        items(shownTargets, key = { it.id }) { target ->
                                            Column {
                                                TextButton(
                                                    enabled = target.enabled,
                                                    onClick = {
                                                        onUpdate { it.copy(perAppAssignments = it.perAppAssignments + (app.packageName to target.id)) }
                                                        picking = false
                                                    },
                                                ) {
                                                    Text(
                                                        target.name + " (" + target.label + ")",
                                                        maxLines = 1, overflow = TextOverflow.Ellipsis,
                                                    )
                                                }
                                                if (!target.enabled && target.reason.isNotEmpty()) {
                                                    Text(
                                                        target.reason,
                                                        style = MaterialTheme.typography.bodySmall,
                                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                        modifier = Modifier.padding(start = 12.dp, bottom = 4.dp),
                                                    )
                                                }
                                            }
                                        }
                                        if (shownTargets.isEmpty()) {
                                            item {
                                                Text(
                                                    stringResource(Res.string.per_app_config_no_match),
                                                    style = MaterialTheme.typography.bodyMedium,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                )
                                            }
                                        }
                                    }
                                }
                            },
                            confirmButton = {},
                        )
                    }
                    AppRow(
                        app = app,
                        checked = checked,
                        enabled = settings.perAppProxyEnabled,
                        assignedName = assignedName,
                        onPickConfig = { picking = true },
                        onToggle = {
                            onUpdate { current ->
                                val next = current.perAppPackages.toMutableSet()
                                if (checked) next.remove(app.packageName)
                                else next.add(app.packageName)
                                current.copy(perAppPackages = next)
                            }
                        },
                    )
                }
                item { Spacer(Modifier.height(24.dp)) }
            }
        }
    }
}

internal enum class PerAppMode { Off, Include, Exclude }

private sealed interface AppsLoadState {
    data object Loading : AppsLoadState
    data object Failed : AppsLoadState
    data class Ready(val apps: List<InstalledApp>) : AppsLoadState
}

private const val APPS_LOAD_TIMEOUT_MS = 15_000L

/** One assignable (or visibly disabled-with-reason) per-app target. */
data class PerAppTarget(
    val id: String,
    val name: String,
    val label: String,
    val enabled: Boolean = true,
    val reason: String = "",
)

/**
 * Compact one-row title (back + title/subtitle), replacing the big
 * hero SettingsHeader so mode/search/list start immediately.
 * RTL-safe: Row order + start/end padding follow
 * LocalLayoutDirection (fa = Rtl), nothing is left/right pinned.
 */
@Composable
private fun PerAppTitleRow() {
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        PageBackButton()
        Column(Modifier.weight(1f)) {
            Text(
                stringResource(Res.string.per_app_title),
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                stringResource(Res.string.per_app_subtitle),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
private fun AppRow(
    app: InstalledApp,
    checked: Boolean,
    enabled: Boolean,
    onToggle: () -> Unit,
    assignedName: String? = null,
    onPickConfig: () -> Unit = {},
) {
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = if (checked) MaterialTheme.colorScheme.primaryContainer
        else androidx.compose.ui.graphics.Color.Transparent,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            Modifier
                .fillMaxWidth()
                .clickable(enabled = enabled, onClick = onToggle)
                .padding(horizontal = 10.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            val platform = LocalPlatform.current
            val icon by produceState<ByteArray?>(app.iconPng, app.packageName) {
                if (value == null) value = withContext(Dispatchers.IO) { platform.appIcon(app.packageName) }
            }
            AppIcon(iconPng = icon, label = app.label)
            Spacer(Modifier.width(10.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    app.label,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    app.packageName,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.75f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            AssistChip(
                onClick = onPickConfig,
                label = {
                    Text(
                        assignedName ?: stringResource(Res.string.per_app_config_default),
                        maxLines = 1, overflow = TextOverflow.Ellipsis,
                    )
                },
                modifier = Modifier.width(120.dp),
            )
            Checkbox(checked = checked, onCheckedChange = { onToggle() }, enabled = enabled)
        }
    }
}

@Composable
private fun AppIcon(iconPng: ByteArray?, label: String) {
    if (iconPng != null) {
        val platformContext = LocalPlatformContext.current
        AsyncImage(
            model = remember(iconPng) {
                ImageRequest.Builder(platformContext).data(iconPng).build()
            },
            contentDescription = null,
            modifier = Modifier.size(30.dp).clip(RoundedCornerShape(9.dp)),
        )
    } else {
        Surface(
            shape = RoundedCornerShape(9.dp),
            color = MaterialTheme.colorScheme.tertiaryContainer,
            modifier = Modifier.size(38.dp),
        ) {
            Box(contentAlignment = Alignment.Center) {
                Text(
                    label.firstOrNull()?.uppercase() ?: "?",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onTertiaryContainer,
                )
            }
        }
    }
}

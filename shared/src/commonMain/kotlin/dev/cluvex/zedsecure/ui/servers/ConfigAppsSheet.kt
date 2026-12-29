@file:OptIn(androidx.compose.material3.ExperimentalMaterial3ExpressiveApi::class)

package dev.cluvex.zedsecure.ui.servers

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ContainedLoadingIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import coil3.compose.AsyncImage
import coil3.compose.LocalPlatformContext
import coil3.request.ImageRequest
import dev.cluvex.zedsecure.core.LogBus
import dev.cluvex.zedsecure.domain.config.ConfigAppAssignments
import dev.cluvex.zedsecure.domain.config.LazyLanePolicy
import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.domain.model.AppSettings
import dev.cluvex.zedsecure.platform.currentTimeMillis
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.ui.platform.InstalledApp
import dev.cluvex.zedsecure.ui.platform.LocalPlatform
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.jetbrains.compose.resources.stringResource

/**
 * Config-side per-app picker ("Apps for this config" in a profile's
 * overflow menu): the mirror of PerAppProxyScreen's per-app config
 * picker. Both edit the same persisted
 * [AppSettings.perAppAssignments] map, so checking an app here shows
 * up there (and the other way round) with no extra sync, and the
 * existing StartPlanner lanes route it on reconnect.
 *
 * [configNames] (profile id -> display name) only labels the
 * "now on: X" subtitle for apps assigned to another config; checking
 * such an app moves it to this config.
 */
@Composable
internal fun ConfigAppsSheet(
    profile: VpnProfile,
    settings: AppSettings,
    configNames: Map<String, String>,
    onUpdate: ((AppSettings) -> AppSettings) -> Unit,
    onDismiss: () -> Unit,
) {
    val platform = LocalPlatform.current
    var query by remember(profile.id) { mutableStateOf("") }
    var showSystem by remember(profile.id) { mutableStateOf(false) }

    // Same laneable rule as the per-app targets in MainScaffold:
    // link/custom profiles bake into the main Xray, engine profiles
    // run beside it; anything else stays visible but cannot take new
    // apps (unassigning an already-assigned app always stays possible).
    val laneable = remember(profile.id) {
        val opened = runCatching { profile.unsealed() }.getOrDefault(profile)
        opened.linkServer != null || opened.isCustom ||
            opened.isAether || opened.isLantern || opened.isGeph ||
            opened.isFirefox || opened.isAppsScript || opened.isPsiphon ||
            opened.isTor || opened.isSsh || opened.isDnsTunnel
    }

    // Never an eternal spinner: same timeout + retry as
    // PerAppProxyScreen (v13 A54: list never came).
    var appsReload by remember(profile.id) { mutableStateOf(0) }
    var appsState by remember(profile.id) {
        mutableStateOf<ConfigAppsLoadState>(ConfigAppsLoadState.Loading)
    }
    LaunchedEffect(profile.id, appsReload) {
        appsState = ConfigAppsLoadState.Loading
        val startedAt = currentTimeMillis()
        val loaded = withTimeoutOrNull(CONFIG_APPS_LOAD_TIMEOUT_MS) {
            withContext(Dispatchers.IO) {
                runCatching { platform.installedApps() }.getOrNull()
            }
        }
        val elapsedMs = currentTimeMillis() - startedAt
        if (loaded.isNullOrEmpty()) {
            LogBus.append("W/ConfigApps: apps=0 in ${elapsedMs}ms (timeout or empty)")
            appsState = ConfigAppsLoadState.Failed
        } else {
            LogBus.append("I/ConfigApps: apps=${loaded.size} in ${elapsedMs}ms")
            appsState = ConfigAppsLoadState.Ready(loaded)
        }
    }
    val apps = (appsState as? ConfigAppsLoadState.Ready)?.apps

    // Order is frozen when the list loads (assigned-to-this first,
    // then assigned elsewhere, then A-Z) so toggling a checkbox does
    // not teleport the row away under the user's finger; the checked
    // state itself always reads the live map.
    val baseList = remember(apps, showSystem, profile.id) {
        val all = apps.orEmpty()
        val assignments = settings.perAppAssignments
        val known = all.mapTo(HashSet()) { it.packageName }
        // Apps assigned here but no longer installed stay listed so
        // they can still be unassigned.
        val extra = ConfigAppAssignments.appsFor(assignments, profile.id)
            .filter { it !in known }
            .map { pkg ->
                InstalledApp(
                    packageName = pkg,
                    label = pkg.substringAfterLast('/').substringAfterLast('\\'),
                    isSystem = false,
                )
            }
        val list = all.filter {
            showSystem || !it.isSystem || it.packageName in assignments
        } + extra
        list.sortedWith(
            compareByDescending<InstalledApp> {
                ConfigAppAssignments.isAssigned(assignments, it.packageName, profile.id)
            }
                .thenByDescending { it.packageName in assignments }
                .thenBy { it.label.lowercase() },
        )
    }
    val visible = remember(baseList, query) {
        if (query.isBlank()) baseList else baseList.filter {
            it.label.contains(query, ignoreCase = true) ||
                it.packageName.contains(query, ignoreCase = true)
        }
    }

    fun toggleApp(packageName: String) {
        onUpdate { current ->
            current.copy(
                perAppAssignments = ConfigAppAssignments.toggle(
                    current.perAppAssignments,
                    packageName,
                    profile.id,
                ),
            )
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(Res.string.config_apps_menu)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    LazyLanePolicy.fixMasqueTypo(profile.name),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    stringResource(
                        Res.string.config_apps_count,
                        ConfigAppAssignments.countFor(settings.perAppAssignments, profile.id),
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary,
                )
                if (laneable) {
                    Text(
                        stringResource(Res.string.config_apps_hint),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    Text(
                        stringResource(Res.string.per_app_config_lane_unsupported),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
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
                when (appsState) {
                    ConfigAppsLoadState.Loading -> Box(
                        Modifier.fillMaxWidth().height(200.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        ContainedLoadingIndicator()
                    }

                    ConfigAppsLoadState.Failed -> Column(
                        Modifier.fillMaxWidth().height(200.dp),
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

                    is ConfigAppsLoadState.Ready -> if (visible.isEmpty()) {
                        Text(
                            stringResource(Res.string.config_apps_no_match),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.height(200.dp),
                        )
                    } else {
                        LazyColumn(Modifier.height(380.dp)) {
                            items(visible, key = { it.packageName }) { app ->
                                val checked = ConfigAppAssignments.isAssigned(
                                    settings.perAppAssignments,
                                    app.packageName,
                                    profile.id,
                                )
                                val otherId = ConfigAppAssignments.otherProfileId(
                                    settings.perAppAssignments,
                                    app.packageName,
                                    profile.id,
                                )
                                val otherName = otherId?.let { id ->
                                    LazyLanePolicy.fixMasqueTypo(configNames[id] ?: id.take(8))
                                }
                                // A non-laneable config takes no new
                                // apps, but removing one always works.
                                val enabled = laneable || checked
                                ConfigAppRow(
                                    app = app,
                                    checked = checked,
                                    enabled = enabled,
                                    otherConfigName = otherName,
                                    onToggle = { toggleApp(app.packageName) },
                                )
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(Res.string.action_close))
            }
        },
    )
}

@Composable
private fun ConfigAppRow(
    app: InstalledApp,
    checked: Boolean,
    enabled: Boolean,
    otherConfigName: String?,
    onToggle: () -> Unit,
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
                .padding(horizontal = 8.dp, vertical = 3.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            val platform = LocalPlatform.current
            val icon by produceState<ByteArray?>(app.iconPng, app.packageName) {
                if (value == null) {
                    value = withContext(Dispatchers.IO) { platform.appIcon(app.packageName) }
                }
            }
            ConfigAppIcon(iconPng = icon, label = app.label)
            Spacer(Modifier.width(10.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    app.label,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                if (otherConfigName != null) {
                    Text(
                        stringResource(Res.string.config_apps_assigned_other, otherConfigName),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                } else {
                    Text(
                        app.packageName,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.75f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
            Checkbox(checked = checked, onCheckedChange = { onToggle() }, enabled = enabled)
        }
    }
}

@Composable
private fun ConfigAppIcon(iconPng: ByteArray?, label: String) {
    if (iconPng != null) {
        val platformContext = LocalPlatformContext.current
        AsyncImage(
            model = remember(iconPng) {
                ImageRequest.Builder(platformContext).data(iconPng).build()
            },
            contentDescription = null,
            modifier = Modifier.size(26.dp).clip(RoundedCornerShape(9.dp)),
        )
    } else {
        Surface(
            shape = RoundedCornerShape(9.dp),
            color = MaterialTheme.colorScheme.tertiaryContainer,
            modifier = Modifier.size(26.dp),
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

private sealed interface ConfigAppsLoadState {
    data object Loading : ConfigAppsLoadState
    data object Failed : ConfigAppsLoadState
    data class Ready(val apps: List<InstalledApp>) : ConfigAppsLoadState
}

private const val CONFIG_APPS_LOAD_TIMEOUT_MS = 15_000L

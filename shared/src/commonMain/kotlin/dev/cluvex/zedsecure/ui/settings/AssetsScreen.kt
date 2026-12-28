@file:OptIn(androidx.compose.material3.ExperimentalMaterial3ExpressiveApi::class)

package dev.cluvex.zedsecure.ui.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ContainedLoadingIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import dev.cluvex.zedsecure.platform.fmtLatin
import dev.cluvex.zedsecure.platform.localWallTime
import org.jetbrains.compose.resources.getString
import org.jetbrains.compose.resources.painterResource
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.data.assets.CustomAssetFile
import dev.cluvex.zedsecure.data.assets.GeoAsset
import dev.cluvex.zedsecure.data.assets.GeoAssets
import dev.cluvex.zedsecure.ui.platform.FilePick
import dev.cluvex.zedsecure.data.assets.GeoAutoFetch
import dev.cluvex.zedsecure.domain.model.AppSettings
import dev.cluvex.zedsecure.domain.model.GeoFilesSource
import dev.cluvex.zedsecure.ui.format.ltrIsolate
import dev.cluvex.zedsecure.ui.platform.LocalPlatform
import kotlinx.coroutines.launch
import dev.cluvex.zedsecure.ui.platform.appVerticalScroll

@Composable
fun AssetsScreen(
    settings: AppSettings,
    contentPadding: PaddingValues,
    modifier: Modifier = Modifier,
    onUpdate: ((AppSettings) -> AppSettings) -> Unit = {},
) {
    val platform = LocalPlatform.current
    val geo = platform.geoAssets
    val scope = androidx.compose.runtime.rememberCoroutineScope()

    Column(
        modifier
            .fillMaxSize()
            .appVerticalScroll(rememberScrollState(), contentPadding)
            .padding(contentPadding),
    ) {
        Spacer(Modifier.height(8.dp))
        SettingsHeader(
            title = stringResource(Res.string.assets_title),
            subtitle = stringResource(Res.string.assets_subtitle),
            art = SettingsArts.Assets,
        )
        Spacer(Modifier.height(14.dp))

        if (geo == null) {
            Text(
                stringResource(Res.string.assets_subtitle),
                Modifier.padding(horizontal = 20.dp),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            return@Column
        }

        var assets by remember { mutableStateOf(geo.state()) }
        var customFiles by remember { mutableStateOf(geo.customFiles()) }
        var pendingPick by remember { mutableStateOf<FilePick?>(null) }
        var pendingName by remember { mutableStateOf("") }
        var deleteTarget by remember { mutableStateOf<CustomAssetFile?>(null) }
        var importing by remember { mutableStateOf(false) }
        var message by remember { mutableStateOf<String?>(null) }
        val fetch by GeoAutoFetch.progress.collectAsState()
        val opened = remember { fetch.turn }
        val busy = importing || fetch.downloading
        // Reload on every entry: a file added in a previous visit (or
        // by another path) must be in the list immediately.
        LaunchedEffect(Unit) {
            assets = geo.state()
            customFiles = geo.customFiles()
        }
        LaunchedEffect(fetch) {
            assets = geo.state()
            customFiles = geo.customFiles()
            if (!fetch.downloading && fetch.turn != opened) {
                message = getString(if (fetch.ok) Res.string.assets_done else Res.string.assets_failed)
            }
        }

        Column(
            Modifier.fillMaxWidth().padding(horizontal = 20.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            // PattNG layout: source at top, + add / cloud download,
            // then ONE list of every .dat in the asset dir.
            SettingsGroup(inset = 0.dp) {
                SettingsListRow(
                    title = stringResource(Res.string.assets_source),
                    options = GeoFilesSource.entries.map { it to it.repo },
                    selected = settings.geoFilesSource,
                    onSelected = { v -> onUpdate { it.copy(geoFilesSource = v) } },
                )
            }
            Text(
                stringResource(Res.string.assets_source_hint),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (geo.supportsCustomFiles) {
                    Button(
                        onClick = {
                            scope.launch {
                                val pick = platform.pickFileBytes()
                                when {
                                    pick == null ->
                                        message = getString(Res.string.assets_custom_pick_failed)
                                    pick.bytes.isEmpty() ->
                                        message = getString(Res.string.assets_custom_empty_file)
                                    pick.name.lowercase().let {
                                        it.endsWith(".crt") || it.endsWith(".key") ||
                                            it.endsWith(".cer") || it.endsWith(".pem")
                                    } -> {
                                        // PattNG MITM flow: CA pair auto-saves
                                        // into assets, no name/save picker.
                                        val saved = platform.importMitmCaFile(pick.name, pick.bytes)
                                        message = if (saved != null) {
                                            getString(Res.string.mitm_ca_imported, saved)
                                        } else {
                                            getString(Res.string.mitm_ca_import_failed)
                                        }
                                    }
                                    pick.bytes.size > GeoAssets.MAX_CUSTOM_BYTES ->
                                        message = getString(Res.string.assets_custom_too_large)
                                    else -> {
                                        pendingName = GeoAssets.suggestedCustomName(
                                            pick.name,
                                            customFiles.map { it.name }.toSet(),
                                        )
                                        pendingPick = pick
                                    }
                                }
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(
                            painterResource(Res.drawable.ic_add),
                            contentDescription = null,
                            modifier = Modifier.size(20.dp),
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(stringResource(Res.string.assets_custom_add))
                    }
                }
                OutlinedButton(
                    onClick = { GeoAutoFetch.request(geo, settings.geoFilesSource) },
                    enabled = !busy,
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(
                        painterResource(Res.drawable.ic_download),
                        contentDescription = null,
                        modifier = Modifier.size(20.dp),
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(stringResource(Res.string.assets_download))
                }
            }

            if (busy) {
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.Center,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    ContainedLoadingIndicator()
                    Spacer(Modifier.width(12.dp))
                    Text(stringResource(Res.string.assets_downloading))
                }
            }

            // Result/error right under the actions — never buried at
            // the bottom of the scroll (v9: add looked silent).
            message?.let {
                Text(
                    it,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.primary,
                )
            }

            // Unified list: geosite, geoip, then every custom .dat.
            assets.sortedBy { if (it.name == GeoAssets.GEOSITE) 0 else 1 }
                .forEach { asset ->
                    AssetCard(
                        asset = asset,
                        onImport = {
                            scope.launch {
                                val pick = platform.pickFileBytes()
                                if (pick == null) {
                                    message = getString(Res.string.assets_custom_pick_failed)
                                    return@launch
                                }
                                importing = true
                                val ok = runCatching {
                                    geo.importBytes(pick.bytes, asset.name)
                                }.getOrDefault(false)
                                assets = geo.state()
                                importing = false
                                message = getString(
                                    if (ok) Res.string.assets_done else Res.string.assets_failed,
                                )
                            }
                        },
                    )
                }
            customFiles.forEach { file ->
                CustomFileCard(file = file, onDelete = { deleteTarget = file })
            }
            if (geo.supportsCustomFiles) {
                Text(
                    stringResource(Res.string.assets_custom_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Text(
                stringResource(Res.string.assets_bundled_note),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(24.dp))
        }

        pendingPick?.let { pick ->
            val cleanName = GeoAssets.sanitizeCustomName(pendingName)
            val reserved = GeoAssets.isReservedName(
                pendingName.substringAfterLast('/').substringAfterLast('\\').trim(),
            )
            val exists = cleanName != null &&
                customFiles.any { it.name.equals(cleanName, ignoreCase = true) }
            AlertDialog(
                onDismissRequest = { pendingPick = null },
                title = { Text(stringResource(Res.string.assets_custom_name_title)) },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            stringResource(Res.string.assets_custom_original_name, pick.name),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Text(
                            stringResource(Res.string.assets_custom_name_hint),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        OutlinedTextField(
                            value = pendingName,
                            onValueChange = { pendingName = it },
                            label = { Text(stringResource(Res.string.assets_custom_name_label)) },
                            singleLine = true,
                            isError = cleanName == null,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        when {
                            reserved -> Text(
                                stringResource(Res.string.assets_custom_reserved_warn),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error,
                            )
                            cleanName == null -> Text(
                                stringResource(Res.string.assets_custom_invalid_name),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error,
                            )
                            cleanName != null && !exists -> Text(
                                stringResource(Res.string.assets_custom_ext_hint, cleanName),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            exists -> Text(
                                stringResource(Res.string.assets_custom_exists_warn),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                    }
                },
                confirmButton = {
                    TextButton(
                        enabled = cleanName != null,
                        onClick = {
                            val name = cleanName ?: return@TextButton
                            val overwrite = exists
                            pendingPick = null
                            scope.launch {
                                importing = true
                                val ok = runCatching {
                                    geo.importCustom(pick.bytes, name, overwrite)
                                }.getOrDefault(false)
                                customFiles = geo.customFiles()
                                importing = false
                                message = if (ok) {
                                    getString(
                                        if (overwrite) Res.string.assets_custom_replaced
                                        else Res.string.assets_custom_added,
                                        name,
                                    )
                                } else {
                                    getString(Res.string.assets_custom_failed)
                                }
                            }
                        },
                    ) {
                        Text(
                            stringResource(
                                if (exists) Res.string.assets_custom_confirm_overwrite
                                else Res.string.assets_custom_confirm_add,
                            ),
                        )
                    }
                },
                dismissButton = {
                    TextButton(onClick = { pendingPick = null }) {
                        Text(stringResource(Res.string.action_cancel))
                    }
                },
            )
        }

        deleteTarget?.let { file ->
            AlertDialog(
                onDismissRequest = { deleteTarget = null },
                title = { Text(stringResource(Res.string.assets_custom_delete_title, file.name)) },
                confirmButton = {
                    TextButton(
                        onClick = {
                            deleteTarget = null
                            scope.launch {
                                val ok = runCatching { geo.deleteCustom(file.name) }.getOrDefault(false)
                                customFiles = geo.customFiles()
                                message = if (ok) {
                                    getString(Res.string.assets_custom_deleted, file.name)
                                } else {
                                    getString(Res.string.assets_custom_failed)
                                }
                            }
                        },
                    ) { Text(stringResource(Res.string.assets_custom_delete)) }
                },
                dismissButton = {
                    TextButton(onClick = { deleteTarget = null }) {
                        Text(stringResource(Res.string.action_cancel))
                    }
                },
            )
        }
    }
}

private fun formatBytes(bytes: Long): String {
    if (bytes < 1024) return "$bytes B"
    val units = listOf("KB", "MB", "GB")
    var value = bytes.toDouble() / 1024
    var i = 0
    while (value >= 1024 && i < units.size - 1) { value /= 1024; i++ }
    val rounded = (value * 10).toLong() / 10.0
    return "$rounded ${units[i]}"
}

@Composable
private fun CustomFileCard(file: CustomAssetFile, onDelete: () -> Unit) {
    Surface(
        shape = RoundedCornerShape(22.dp),
        color = dev.cluvex.zedsecure.ui.glass.glassSurface(MaterialTheme.colorScheme.surfaceContainerHigh),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            Modifier.fillMaxWidth().padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                painterResource(Res.drawable.ic_description),
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(26.dp),
            )
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    file.name,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Text(
                    stringResource(
                        Res.string.assets_size,
                        ltrIsolate(formatBytes(file.sizeBytes)),
                        ltrIsolate(assetDate(file.updatedAt)),
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            IconButton(onClick = onDelete) {
                Icon(
                    painterResource(Res.drawable.ic_delete),
                    contentDescription = stringResource(Res.string.assets_custom_delete),
                    tint = MaterialTheme.colorScheme.error,
                )
            }
        }
    }
}

@Composable
private fun AssetCard(asset: GeoAsset, onImport: () -> Unit) {
    Surface(
        shape = RoundedCornerShape(22.dp),
        color = dev.cluvex.zedsecure.ui.glass.glassSurface(MaterialTheme.colorScheme.surfaceContainerHigh),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            Modifier.fillMaxWidth().padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                painterResource(Res.drawable.ic_description),
                contentDescription = null,
                tint = if (asset.present) MaterialTheme.colorScheme.primary
                else MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(26.dp),
            )
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    asset.name,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Text(
                    if (asset.present) {
                        stringResource(Res.string.assets_size, ltrIsolate(formatBytes(asset.sizeBytes)), ltrIsolate(assetDate(asset.updatedAt)))
                    } else {
                        stringResource(Res.string.assets_missing)
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                asset.source?.let { source ->
                    Text(
                        source.owner,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            OutlinedButton(onClick = onImport) {
                Text(stringResource(Res.string.assets_import))
            }
        }
    }
}

private fun assetDate(ms: Long): String =
    if (ms <= 0L) "" else localWallTime(ms).let { "%04d-%02d-%02d".fmtLatin(it.year, it.month, it.day) }

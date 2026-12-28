@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package dev.cluvex.zedsecure.ui.servers

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SheetValue
import androidx.compose.material3.Text
import androidx.compose.material3.rememberBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.cluvex.zedsecure.data.config.ConfigRepository
import dev.cluvex.zedsecure.domain.config.AppsScriptProfile
import dev.cluvex.zedsecure.domain.config.MitmDomainFronting
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.ui.components.PickerField
import dev.cluvex.zedsecure.ui.platform.LocalPlatform
import dev.cluvex.zedsecure.ui.platform.appVerticalScroll
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.jetbrains.compose.resources.StringResource
import org.jetbrains.compose.resources.getString
import org.jetbrains.compose.resources.stringResource

/**
 * Zyrln / MasterHttpRelay profile sheet: paste the shared
 * {"url","key"} JSON or fill deployment URL/ID + auth key by hand.
 * The description text (what it is / how to connect / when to use)
 * switches with the relay type.
 */
@Composable
fun AppsScriptSheet(
    onDismiss: () -> Unit,
    onSave: (name: String, AppsScriptProfile) -> Unit,
    initial: AppsScriptProfile? = null,
    initialName: String = "",
) {
    val platform = LocalPlatform.current
    val scope = rememberCoroutineScope()
    var name by remember { mutableStateOf(initialName) }
    var kind by remember { mutableStateOf(initial?.kind ?: AppsScriptProfile.KIND_ZYRLN) }
    var importJson by remember { mutableStateOf("") }
    var scriptUrl by remember { mutableStateOf(initial?.scriptUrl ?: "") }
    var authKey by remember { mutableStateOf(initial?.authKey ?: "") }
    var frontDomain by remember { mutableStateOf(initial?.frontDomain ?: AppsScriptProfile.DEFAULT_FRONT) }
    var mode by remember { mutableStateOf(initial?.mode ?: AppsScriptProfile.MODE_AUTO) }

    val draft = AppsScriptProfile(kind, scriptUrl, authKey, frontDomain, mode).normalized()

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberBottomSheetState(SheetValue.Hidden, setOf(SheetValue.Hidden, SheetValue.Expanded)),
    ) {
        Column(
            Modifier.fillMaxWidth().appVerticalScroll(rememberScrollState()).imePadding()
                .padding(start = 20.dp, end = 20.dp, bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                stringResource(Res.string.apps_script_add_title),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
            )
            Text(
                stringResource(
                    if (kind == AppsScriptProfile.KIND_MASTER_HTTP_RELAY) {
                        Res.string.apps_script_desc_master
                    } else {
                        Res.string.apps_script_desc_zyrln
                    },
                ),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            PickerField(
                label = stringResource(Res.string.apps_script_kind),
                options = listOf(
                    AppsScriptProfile.KIND_ZYRLN to stringResource(Res.string.apps_script_kind_zyrln),
                    AppsScriptProfile.KIND_MASTER_HTTP_RELAY to stringResource(Res.string.apps_script_kind_master),
                ),
                selected = kind,
                onSelect = { kind = it },
            )
            RelayField(name, Res.string.manual_remark) { name = it }
            RelayField(importJson, Res.string.apps_script_import_json, minLines = 2) { importJson = it }
            OutlinedButton(
                enabled = importJson.isNotBlank(),
                onClick = {
                    val parsed = AppsScriptProfile.parseImportJson(importJson)
                    if (parsed == null) {
                        scope.launch { platform.toast(getString(Res.string.apps_script_import_bad)) }
                    } else {
                        kind = parsed.kind
                        scriptUrl = parsed.scriptUrl
                        authKey = parsed.authKey
                        frontDomain = parsed.frontDomain
                        mode = parsed.mode
                    }
                },
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth().height(48.dp),
            ) { Text(stringResource(Res.string.apps_script_import_apply)) }
            RelayField(scriptUrl, Res.string.apps_script_url, stringResource(Res.string.apps_script_url_hint)) {
                scriptUrl = it
            }
            RelayField(authKey, Res.string.apps_script_key) { authKey = it }
            RelayField(frontDomain, Res.string.apps_script_front, AppsScriptProfile.DEFAULT_FRONT) {
                frontDomain = it
            }
            PickerField(
                label = stringResource(Res.string.apps_script_mode),
                options = listOf(
                    AppsScriptProfile.MODE_AUTO to stringResource(Res.string.apps_script_mode_auto),
                    AppsScriptProfile.MODE_TUNNEL to stringResource(Res.string.apps_script_mode_tunnel),
                    AppsScriptProfile.MODE_FETCH to stringResource(Res.string.apps_script_mode_fetch),
                ),
                selected = mode,
                onSelect = { mode = it },
            )
            Text(
                stringResource(Res.string.apps_script_deploy_warning),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
            if (kind == AppsScriptProfile.KIND_MASTER_HTTP_RELAY || mode != AppsScriptProfile.MODE_TUNNEL) {
                Text(
                    stringResource(Res.string.mitm_install_steps),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Text(
                stringResource(Res.string.apps_script_mode_note),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Button(
                enabled = draft.isValid,
                onClick = { onSave(name.trim(), draft) },
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth().height(54.dp),
            ) { Text(stringResource(Res.string.action_save), fontWeight = FontWeight.SemiBold) }
        }
    }
}

/**
 * MITM-DomainFronting sheet: description, personal CA generation /
 * export (mycert.crt only — the key never leaves the app), Android
 * install steps, and the one-tap subscription import (fragA/fragB/oob
 * raw JSON profiles).
 */
@Composable
fun MitmSheet(
    repository: ConfigRepository,
    onDismiss: () -> Unit,
    onImported: () -> Unit,
) {
    val platform = LocalPlatform.current
    val scope = rememberCoroutineScope()
    var caInfo by remember { mutableStateOf(platform.mitmCaInfo()) }
    var importing by remember { mutableStateOf(false) }
    var confirmRegenerate by remember { mutableStateOf(false) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberBottomSheetState(SheetValue.Hidden, setOf(SheetValue.Hidden, SheetValue.Expanded)),
    ) {
        Column(
            Modifier.fillMaxWidth().appVerticalScroll(rememberScrollState()).imePadding()
                .padding(start = 20.dp, end = 20.dp, bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                stringResource(Res.string.mitm_add_title),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
            )
            Text(
                stringResource(Res.string.mitm_desc),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                stringResource(Res.string.mitm_ca_title),
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )
            when {
                !caInfo.supported -> Text(
                    stringResource(Res.string.mitm_ca_unsupported),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error,
                )
                !caInfo.present -> Text(
                    stringResource(Res.string.mitm_ca_missing),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                else -> Text(
                    stringResource(
                        Res.string.mitm_ca_present,
                        caInfo.subject,
                        formatCaDate(caInfo.notAfterMs),
                        caInfo.fingerprintSha256,
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (caInfo.supported && !caInfo.present) {
                Button(
                    onClick = {
                        scope.launch {
                            caInfo = withContext(Dispatchers.Default) { platform.generateMitmCa(force = false) }
                        }
                    },
                    shape = RoundedCornerShape(18.dp),
                    modifier = Modifier.fillMaxWidth().height(54.dp),
                ) { Text(stringResource(Res.string.mitm_ca_generate), fontWeight = FontWeight.SemiBold) }
            }
            if (caInfo.supported && caInfo.present) {
                OutlinedButton(
                    onClick = {
                        platform.mitmCaCertPem()?.let { pem ->
                            platform.shareFiles(listOf(MitmDomainFronting.CERT_FILE to pem))
                        }
                    },
                    shape = RoundedCornerShape(18.dp),
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                ) { Text(stringResource(Res.string.mitm_ca_export)) }
                OutlinedButton(
                    onClick = {
                        platform.mitmCaCertPem()?.let { pem ->
                            platform.saveFile(MitmDomainFronting.CERT_FILE, "application/x-x509-ca-cert", pem)
                        }
                    },
                    shape = RoundedCornerShape(18.dp),
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                ) { Text(stringResource(Res.string.mitm_ca_save)) }
                OutlinedButton(
                    onClick = {
                        if (!confirmRegenerate) {
                            confirmRegenerate = true
                        } else {
                            confirmRegenerate = false
                            scope.launch {
                                caInfo = withContext(Dispatchers.Default) { platform.generateMitmCa(force = true) }
                            }
                        }
                    },
                    shape = RoundedCornerShape(18.dp),
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                ) { Text(stringResource(Res.string.mitm_ca_regenerate)) }
            }
            Text(
                stringResource(Res.string.mitm_install_steps),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Button(
                enabled = !importing,
                onClick = {
                    importing = true
                    scope.launch {
                        val result = repository.importSubscriptionUrl(
                            MitmDomainFronting.SUBSCRIPTION_URL,
                            name = MitmDomainFronting.NAME,
                        )
                        importing = false
                        result.onSuccess { imported ->
                            platform.toast(getString(Res.string.mitm_imported, imported.count))
                            onImported()
                        }.onFailure {
                            platform.toast(getString(Res.string.mitm_import_failed))
                        }
                    }
                },
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth().height(54.dp),
            ) {
                Text(
                    stringResource(if (importing) Res.string.mitm_importing else Res.string.mitm_import),
                    fontWeight = FontWeight.SemiBold,
                )
            }
        }
    }
}

private fun formatCaDate(epochMs: Long): String {
    if (epochMs <= 0) return "-"
    // Civil date from epoch days (no platform date formatter in common code).
    val days = epochMs / 86_400_000L
    var year = 1970
    var remaining = days
    while (true) {
        val yearDays = if (isLeap(year)) 366 else 365
        if (remaining < yearDays) break
        remaining -= yearDays
        year++
    }
    val monthDays = intArrayOf(31, if (isLeap(year)) 29 else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
    var month = 0
    while (remaining >= monthDays[month]) {
        remaining -= monthDays[month]
        month++
    }
    return "$year-${(month + 1).toString().padStart(2, '0')}-${(remaining + 1).toString().padStart(2, '0')}"
}

private fun isLeap(year: Int): Boolean = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)

@Composable
private fun RelayField(
    value: String,
    labelRes: StringResource,
    placeholder: String? = null,
    minLines: Int = 1,
    onChange: (String) -> Unit,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(stringResource(labelRes)) },
        placeholder = placeholder?.let { { Text(it) } },
        singleLine = minLines == 1,
        minLines = minLines,
        modifier = Modifier.fillMaxWidth(),
    )
}

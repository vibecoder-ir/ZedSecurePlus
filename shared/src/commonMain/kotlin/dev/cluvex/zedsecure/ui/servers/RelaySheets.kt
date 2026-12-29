@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package dev.cluvex.zedsecure.ui.servers

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Checkbox
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.TextButton
import androidx.compose.ui.Alignment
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
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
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
import dev.cluvex.zedsecure.domain.config.AppsScriptTestResult
import dev.cluvex.zedsecure.domain.config.MHR_403_GUIDANCE_FA
import dev.cluvex.zedsecure.domain.config.MitmDomainFronting
import dev.cluvex.zedsecure.domain.config.PersonalCaKind
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.ui.components.PickerField
import dev.cluvex.zedsecure.ui.platform.LocalPlatform
import dev.cluvex.zedsecure.ui.platform.appVerticalScroll
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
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
    var frontDomain by remember {
        mutableStateOf(
            initial?.frontDomain ?: if (initial?.kind == AppsScriptProfile.KIND_MASTER_HTTP_RELAY) {
                AppsScriptProfile.DEFAULT_MHR_FRONT
            } else AppsScriptProfile.DEFAULT_FRONT,
        )
    }
    var mode by remember { mutableStateOf(initial?.mode ?: AppsScriptProfile.MODE_AUTO) }
    // mhrv-rs v1.9.38 settings state
    var mhrMode by remember { mutableStateOf(initial?.mhrMode ?: AppsScriptProfile.MHR_MODE_MITM) }
    var googleIp by remember { mutableStateOf(initial?.googleIp ?: AppsScriptProfile.DEFAULT_GOOGLE_IP) }
    var enabledSnis by remember { mutableStateOf(initial?.enabledSnis ?: AppsScriptProfile.DEFAULT_SNI_POOL) }
    var customSnis by remember { mutableStateOf(initial?.customSnis ?: emptyList()) }
    var customSniText by remember { mutableStateOf("") }
    var sniResults by remember { mutableStateOf<Map<String, Long>>(emptyMap()) }
    var verifyTls by remember { mutableStateOf(initial?.verifyUpstreamTls ?: true) }
    var youtubeRelay by remember { mutableStateOf(initial?.youtubeThroughRelay ?: false) }
    var logLevel by remember { mutableStateOf(initial?.logLevel ?: "info") }
    var parallelRelay by remember { mutableStateOf((initial?.parallelRelay ?: 2).toFloat()) }
    var blockQuic by remember { mutableStateOf(initial?.blockQuic ?: true) }
    var blockStun by remember { mutableStateOf(initial?.blockStunTurn ?: true) }
    var blockDoh by remember { mutableStateOf(initial?.blockDoh ?: true) }
    var bypassDoh by remember { mutableStateOf(initial?.bypassDoh ?: false) }
    var coalesceStep by remember { mutableStateOf((initial?.coalesceStepMs ?: 10).toFloat()) }
    var coalesceMax by remember { mutableStateOf((initial?.coalesceMaxMs ?: 1004).toFloat()) }
    var upstreamSocks5 by remember { mutableStateOf(initial?.upstreamSocks5 ?: "") }
    var splitMode by remember { mutableStateOf(initial?.appSplitMode ?: AppsScriptProfile.SPLIT_ALL) }
    var splitPackages by remember { mutableStateOf(initial?.appSplitPackages ?: emptyList()) }
    var showAppPicker by remember { mutableStateOf(false) }
    var mhrTesting by remember { mutableStateOf(false) }
    var mhrTestResult by remember { mutableStateOf<AppsScriptTestResult?>(null) }
    var installedApps by remember { mutableStateOf<List<dev.cluvex.zedsecure.ui.platform.InstalledApp>>(emptyList()) }

    val draft = AppsScriptProfile(
        kind = kind, scriptUrl = scriptUrl, authKey = authKey,
        frontDomain = frontDomain, mode = mode, mhrMode = mhrMode,
        googleIp = googleIp, enabledSnis = enabledSnis, customSnis = customSnis,
        verifyUpstreamTls = verifyTls, youtubeThroughRelay = youtubeRelay,
        logLevel = logLevel, parallelRelay = parallelRelay.toInt(),
        blockQuic = blockQuic, blockStunTurn = blockStun, blockDoh = blockDoh,
        bypassDoh = bypassDoh, coalesceStepMs = coalesceStep.toInt(),
        coalesceMaxMs = coalesceMax.toInt(), upstreamSocks5 = upstreamSocks5,
        appSplitMode = splitMode, appSplitPackages = splitPackages,
    ).normalized()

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
            // MHR CA prominence (v21): right after title/name,
            // before import/mode/network sections, so a missing
            // CA is seen first instead of buried at the bottom.
            // Fetch/MHR HTTPS leaves are signed by the MHR CA
            // (mhr-ca.*), separate from MITM mycert.* — shown for
            // MasterHttpRelay and for Zyrln fetch/auto alike
            // (auto can fall back to fetch).
            if (kind == AppsScriptProfile.KIND_MASTER_HTTP_RELAY || mode != AppsScriptProfile.MODE_TUNNEL) {
                Text(
                    stringResource(Res.string.mhr_ca_title),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                )
                PersonalCaControls(PersonalCaKind.MHR, prominentWarning = true)
                Text(
                    stringResource(Res.string.mhr_cert_note),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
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
                        googleIp = parsed.googleIp
                        upstreamSocks5 = parsed.upstreamSocks5
                    }
                },
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth().height(48.dp),
            ) { Text(stringResource(Res.string.apps_script_import_apply)) }
            RelayField(scriptUrl, Res.string.apps_script_url, stringResource(Res.string.apps_script_url_hint)) {
                scriptUrl = it
                mhrTestResult = null
            }
            RelayField(authKey, Res.string.apps_script_key) {
                authKey = it
                mhrTestResult = null
            }
            RelayField(frontDomain, Res.string.apps_script_front, AppsScriptProfile.DEFAULT_FRONT) {
                frontDomain = it
            }
            // In-app MHR deployment test: one real small fetch
            // through the fronted exec URL, exact HTTP status
            // shown (never a vague ok/fail), with the Persian
            // Anyone / Execute-as-Me / Deployment-ID guidance on
            // an exact 403.
            if (kind == AppsScriptProfile.KIND_MASTER_HTTP_RELAY) {
                OutlinedButton(
                    enabled = draft.isValid && !mhrTesting,
                    onClick = {
                        mhrTesting = true
                        mhrTestResult = null
                        val toTest = draft
                        scope.launch {
                            mhrTestResult = withContext(Dispatchers.IO) {
                                runCatching { platform.testAppsScript(toTest) }
                                    .getOrElse {
                                        AppsScriptTestResult(
                                            ok = false,
                                            message = it.message ?: it.javaClass.simpleName,
                                        )
                                    }
                            }
                            mhrTesting = false
                        }
                    },
                    shape = RoundedCornerShape(18.dp),
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                ) {
                    Text(
                        stringResource(
                            if (mhrTesting) Res.string.mhr_deployment_testing
                            else Res.string.mhr_deployment_test,
                        ),
                    )
                }
                mhrTestResult?.let { result ->
                    Surface(
                        shape = RoundedCornerShape(18.dp),
                        color = if (result.ok) {
                            MaterialTheme.colorScheme.primaryContainer
                        } else {
                            MaterialTheme.colorScheme.errorContainer
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Text(
                                buildString {
                                    append(if (result.ok) "✅ " else "❌ ")
                                    append("HTTP ").append(result.httpStatus?.toString() ?: "—")
                                    result.relayStatus?.let { append(" · s=").append(it) }
                                },
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                result.message,
                                style = MaterialTheme.typography.bodySmall,
                            )
                            if (result.isForbidden &&
                                MHR_403_GUIDANCE_FA !in result.message
                            ) {
                                Text(
                                    MHR_403_GUIDANCE_FA,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontWeight = FontWeight.SemiBold,
                                )
                            }
                        }
                    }
                }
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

            if (kind == AppsScriptProfile.KIND_MASTER_HTTP_RELAY) {
                Text(stringResource(Res.string.mhr_mode), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                PickerField(
                    label = stringResource(Res.string.mhr_mode),
                    options = listOf(
                        AppsScriptProfile.MHR_MODE_MITM to stringResource(Res.string.mhr_mode_mitm),
                        AppsScriptProfile.MHR_MODE_DIRECT to stringResource(Res.string.mhr_mode_direct),
                        AppsScriptProfile.MHR_MODE_FULL_TUNNEL to stringResource(Res.string.mhr_mode_full),
                    ),
                    selected = mhrMode,
                    onSelect = { mhrMode = it },
                )
                Text(stringResource(Res.string.mhr_network), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    OutlinedTextField(
                        value = googleIp, onValueChange = { googleIp = it },
                        label = { Text(stringResource(Res.string.mhr_google_ip)) },
                        singleLine = true, modifier = Modifier.weight(1f),
                    )
                    OutlinedTextField(
                        value = frontDomain, onValueChange = { frontDomain = it },
                        label = { Text(stringResource(Res.string.mhr_front_domain)) },
                        singleLine = true, modifier = Modifier.weight(1f),
                    )
                }
                TextButton(onClick = {
                    scope.launch {
                        val ip = withContext(Dispatchers.IO) {
                            platform.resolveIpv4(frontDomain.ifBlank { "www.google.com" })
                                ?: platform.resolveIpv4("www.google.com")
                        }
                        if (ip != null) {
                            googleIp = ip
                            platform.toast(getString(Res.string.mhr_detected, ip))
                        } else {
                            platform.toast(getString(Res.string.mhr_detect_failed))
                        }
                    }
                }) { Text(stringResource(Res.string.mhr_autodetect)) }

                Text(stringResource(Res.string.mhr_split), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Text(stringResource(Res.string.mhr_split_desc), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                listOf(
                    AppsScriptProfile.SPLIT_ALL to Res.string.mhr_split_all,
                    AppsScriptProfile.SPLIT_ONLY to Res.string.mhr_split_only,
                    AppsScriptProfile.SPLIT_EXCEPT to Res.string.mhr_split_except,
                ).forEach { (value, label) ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(selected = splitMode == value, onClick = { splitMode = value })
                        Text(stringResource(label))
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(stringResource(Res.string.mhr_apps_selected, splitPackages.size))
                    Spacer(Modifier.width(12.dp))
                    TextButton(onClick = {
                        showAppPicker = !showAppPicker
                        if (showAppPicker && installedApps.isEmpty()) {
                            scope.launch {
                                installedApps = withContext(Dispatchers.IO) {
                                    runCatching { platform.installedApps() }.getOrDefault(emptyList())
                                        .filter { !it.isSystem }.sortedBy { it.label.lowercase() }
                                }
                            }
                        }
                    }) { Text(stringResource(Res.string.mhr_pick_apps)) }
                }
                if (showAppPicker) {
                    installedApps.take(200).forEach { app ->
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(
                                checked = app.packageName in splitPackages,
                                onCheckedChange = { checked ->
                                    splitPackages = if (checked) {
                                        (splitPackages + app.packageName).distinct()
                                    } else splitPackages - app.packageName
                                },
                            )
                            Text("${app.label} (${app.packageName})", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }

                Text(stringResource(Res.string.mhr_sni_pool), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Text(stringResource(Res.string.mhr_sni_desc), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                (AppsScriptProfile.DEFAULT_SNI_POOL + customSnis).distinct().forEach { sni ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(
                            checked = sni in enabledSnis,
                            onCheckedChange = { checked ->
                                enabledSnis = if (checked) (enabledSnis + sni).distinct() else enabledSnis - sni
                            },
                        )
                        Text(sni, modifier = Modifier.weight(1f))
                        sniResults[sni]?.let { ms ->
                            Text(
                                if (ms >= 0) stringResource(Res.string.mhr_sni_ok, "", ms).trim()
                                else stringResource(Res.string.mhr_sni_fail, ""),
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        TextButton(onClick = {
                            scope.launch {
                                val ms = withContext(Dispatchers.IO) { platform.testSni(googleIp, sni) }
                                sniResults = sniResults + (sni to ms)
                            }
                        }) { Text(stringResource(Res.string.mhr_test)) }
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = customSniText, onValueChange = { customSniText = it },
                        label = { Text(stringResource(Res.string.mhr_custom_sni)) },
                        singleLine = true, modifier = Modifier.weight(1f),
                    )
                    TextButton(
                        enabled = customSniText.isNotBlank(),
                        onClick = {
                            val sni = customSniText.trim().lowercase()
                            if (sni.isNotEmpty()) {
                                customSnis = (customSnis + sni).distinct()
                                enabledSnis = (enabledSnis + sni).distinct()
                                customSniText = ""
                            }
                        },
                    ) { Text(stringResource(Res.string.mhr_add)) }
                }
                TextButton(onClick = {
                    scope.launch {
                        val pool = (AppsScriptProfile.DEFAULT_SNI_POOL + customSnis).distinct()
                        val results = withContext(Dispatchers.IO) {
                            pool.associateWith { platform.testSni(googleIp, it) }
                        }
                        sniResults = results
                    }
                }) { Text(stringResource(Res.string.mhr_test_all)) }

                Text(stringResource(Res.string.mhr_advanced), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                MhrSwitch(Res.string.mhr_verify_tls, Res.string.mhr_verify_tls_desc, verifyTls) { verifyTls = it }
                MhrSwitch(Res.string.mhr_youtube, Res.string.mhr_youtube_desc, youtubeRelay) { youtubeRelay = it }
                PickerField(
                    label = stringResource(Res.string.mhr_log_level),
                    options = listOf("debug", "info", "warn", "error").map { it to it },
                    selected = logLevel,
                    onSelect = { logLevel = it },
                )
                Text(stringResource(Res.string.mhr_parallel, parallelRelay.toInt()))
                Slider(
                    value = parallelRelay, onValueChange = { parallelRelay = it },
                    valueRange = 1f..4f, steps = 2,
                )
                Text(stringResource(Res.string.mhr_parallel_desc), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                MhrSwitch(Res.string.mhr_block_quic, Res.string.mhr_block_quic_desc, blockQuic) { blockQuic = it }
                MhrSwitch(Res.string.mhr_block_stun, Res.string.mhr_block_stun_desc, blockStun) { blockStun = it }
                MhrSwitch(Res.string.mhr_block_doh, Res.string.mhr_block_doh_desc, blockDoh) { blockDoh = it }
                MhrSwitch(Res.string.mhr_bypass_doh, Res.string.mhr_bypass_doh_desc, bypassDoh) { bypassDoh = it }
                Text(stringResource(Res.string.mhr_coalesce_step, coalesceStep.toInt()))
                Slider(value = coalesceStep, onValueChange = { coalesceStep = it }, valueRange = 0f..100f)
                Text(stringResource(Res.string.mhr_coalesce_max, coalesceMax.toInt()))
                Slider(value = coalesceMax, onValueChange = { coalesceMax = it }, valueRange = 0f..2000f)
                RelayField(upstreamSocks5, Res.string.mhr_upstream) { upstreamSocks5 = it }
                Text(stringResource(Res.string.mhr_upstream_desc), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Text(
                stringResource(Res.string.apps_script_deploy_warning),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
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
    var importing by remember { mutableStateOf(false) }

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
            PersonalCaControls(PersonalCaKind.MITM)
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

/**
 * One personal CA pair's controls (MITM mycert.* or MHR mhr-ca.*):
 * generate/regenerate, save the cert to Downloads under its exact
 * in-app name, export/share, one-tap Android install, import, and
 * installed-in-user-CA-store status (fingerprint match, refreshed
 * while the sheet is open so returning from the installer updates
 * it). The private key is never exported here.
 */
@Composable
private fun PersonalCaControls(kind: PersonalCaKind, prominentWarning: Boolean = false) {
    val platform = LocalPlatform.current
    val scope = rememberCoroutineScope()
    var info by remember(kind) { mutableStateOf(platform.caInfo(kind)) }
    var confirmRegenerate by remember(kind) { mutableStateOf(false) }
    LaunchedEffect(kind) {
        while (true) {
            delay(2_500)
            info = withContext(Dispatchers.IO) { platform.caInfo(kind) }
        }
    }
    suspend fun refresh() {
        info = withContext(Dispatchers.IO) { platform.caInfo(kind) }
    }
    // Prominent warning (MHR sheet only; MITM sheet passes
    // prominentWarning=false and is unchanged): not-installed /
    // unknown / missing CA sits in an errorContainer surface so
    // it cannot be scrolled past unnoticed.
    val warnNotInstalled = prominentWarning && info.installed != true
    if (warnNotInstalled) {
        Surface(
            shape = RoundedCornerShape(18.dp),
            color = MaterialTheme.colorScheme.errorContainer,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    stringResource(Res.string.mhr_ca_not_ready_warning),
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                )
                PersonalCaStatus(kind, info, onErrorContainer = true)
            }
        }
    } else {
        PersonalCaStatus(kind, info, onErrorContainer = false)
    }
    if (info.supported && !info.present) {
        Button(
            onClick = {
                scope.launch {
                    info = withContext(Dispatchers.Default) { platform.generateCa(kind, force = false) }
                }
            },
            shape = RoundedCornerShape(18.dp),
            modifier = Modifier.fillMaxWidth().height(54.dp),
        ) {
            Text(
                stringResource(Res.string.ca_generate, kind.certFile, kind.keyFile),
                fontWeight = FontWeight.SemiBold,
            )
        }
    }
    if (info.supported && info.present) {
        Button(
            onClick = {
                scope.launch {
                    withContext(Dispatchers.IO) { platform.installCaCertificate(kind) }
                    refresh()
                }
            },
            shape = RoundedCornerShape(18.dp),
            modifier = Modifier.fillMaxWidth().height(54.dp),
        ) {
            Text(
                stringResource(Res.string.ca_install, kind.certFile),
                fontWeight = FontWeight.SemiBold,
            )
        }
        OutlinedButton(
            onClick = {
                scope.launch {
                    val saved = withContext(Dispatchers.IO) { platform.saveCaCertToDownloads(kind) }
                    refresh()
                    platform.toast(
                        if (saved != null) getString(Res.string.ca_saved_downloads, saved)
                        else getString(Res.string.ca_save_failed, kind.certFile),
                    )
                }
            },
            shape = RoundedCornerShape(18.dp),
            modifier = Modifier.fillMaxWidth().height(48.dp),
        ) { Text(stringResource(Res.string.ca_save_downloads, kind.certFile)) }
        OutlinedButton(
            onClick = {
                platform.caCertPem(kind)?.let { pem ->
                    platform.shareFiles(listOf(kind.certFile to pem))
                }
            },
            shape = RoundedCornerShape(18.dp),
            modifier = Modifier.fillMaxWidth().height(48.dp),
        ) { Text(stringResource(Res.string.ca_export_share, kind.certFile)) }
        OutlinedButton(
            onClick = {
                if (!confirmRegenerate) {
                    confirmRegenerate = true
                } else {
                    confirmRegenerate = false
                    scope.launch {
                        info = withContext(Dispatchers.Default) { platform.generateCa(kind, force = true) }
                    }
                }
            },
            shape = RoundedCornerShape(18.dp),
            modifier = Modifier.fillMaxWidth().height(48.dp),
        ) { Text(stringResource(Res.string.ca_regenerate, kind.certFile)) }
    }
    if (info.supported) {
        OutlinedButton(
            onClick = {
                scope.launch {
                    val pick = platform.pickFileBytes() ?: return@launch
                    val saved = withContext(Dispatchers.IO) {
                        platform.importCaFile(kind, pick.name, pick.bytes)
                    }
                    refresh()
                    platform.toast(
                        if (saved != null) getString(Res.string.ca_imported, saved)
                        else getString(Res.string.mitm_ca_import_failed),
                    )
                }
            },
            shape = RoundedCornerShape(18.dp),
            modifier = Modifier.fillMaxWidth().height(48.dp),
        ) { Text(stringResource(Res.string.ca_import_file, kind.certFile, kind.keyFile)) }
    }
}

/** Status texts of one personal CA pair; [onErrorContainer] recolors them for the warning surface. */
@Composable
private fun PersonalCaStatus(
    kind: PersonalCaKind,
    info: dev.cluvex.zedsecure.ui.platform.MitmCaInfo,
    onErrorContainer: Boolean,
) {
    val muted = if (onErrorContainer) {
        MaterialTheme.colorScheme.onErrorContainer
    } else {
        MaterialTheme.colorScheme.onSurfaceVariant
    }
    val alert = if (onErrorContainer) {
        MaterialTheme.colorScheme.onErrorContainer
    } else {
        MaterialTheme.colorScheme.error
    }
    when {
        !info.supported -> Text(
            stringResource(Res.string.mitm_ca_unsupported),
            style = MaterialTheme.typography.bodyMedium,
            color = alert,
        )
        !info.present -> Text(
            stringResource(Res.string.ca_pair_missing, kind.certFile, kind.keyFile),
            style = MaterialTheme.typography.bodyMedium,
            color = muted,
        )
        else -> {
            Text(
                stringResource(
                    Res.string.ca_pair_present,
                    kind.certFile,
                    kind.keyFile,
                    info.fingerprintShort,
                ),
                style = MaterialTheme.typography.bodySmall,
                color = muted,
            )
            Text(
                when (info.installed) {
                    true -> stringResource(Res.string.ca_status_installed, info.fingerprintShort)
                    false -> stringResource(
                        Res.string.ca_status_not_installed,
                        kind.certFile,
                        info.fingerprintShort,
                    )
                    null -> stringResource(Res.string.ca_status_unknown, info.fingerprintShort)
                },
                style = MaterialTheme.typography.bodySmall,
                color = if (info.installed == true) {
                    MaterialTheme.colorScheme.primary
                } else {
                    alert
                },
            )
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


@Composable
private fun MhrSwitch(title: StringResource, desc: StringResource, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(stringResource(title), style = MaterialTheme.typography.bodyLarge)
            Text(
                stringResource(desc),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Switch(checked = checked, onCheckedChange = onChange)
    }
}

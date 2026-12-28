package dev.cluvex.zedsecure.ui.home

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.cluvex.zedsecure.core.NetMergeState
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.net_merge
import dev.cluvex.zedsecure.shared.resources.net_merge_absent
import dev.cluvex.zedsecure.shared.resources.net_merge_cellular
import dev.cluvex.zedsecure.shared.resources.net_merge_ethernet
import dev.cluvex.zedsecure.shared.resources.net_merge_networks
import dev.cluvex.zedsecure.shared.resources.net_merge_networks_sum
import dev.cluvex.zedsecure.shared.resources.net_merge_one_network
import dev.cluvex.zedsecure.shared.resources.net_merge_present
import dev.cluvex.zedsecure.shared.resources.net_merge_probe_failed
import dev.cluvex.zedsecure.shared.resources.net_merge_probing
import dev.cluvex.zedsecure.shared.resources.net_merge_measured_share
import dev.cluvex.zedsecure.shared.resources.net_merge_share
import dev.cluvex.zedsecure.shared.resources.net_merge_split_evenly
import dev.cluvex.zedsecure.shared.resources.net_merge_sum
import dev.cluvex.zedsecure.shared.resources.net_merge_wifi
import dev.cluvex.zedsecure.ui.format.formatBytes
import dev.cluvex.zedsecure.ui.format.ltrIsolate
import dev.cluvex.zedsecure.ui.platform.LocalPlatform
import org.jetbrains.compose.resources.stringResource

/**
 * Net-merge home toggle state, provided by MainScaffold so every
 * home design (Noir/Bento/Glass/Pixel/Old) can drop the same card
 * under its connect control without threading params everywhere.
 */
data class NetMergeUi(
    val enabled: Boolean,
    val splitEvenly: Boolean,
    val onChange: (enabled: Boolean, splitEvenly: Boolean) -> Unit,
)

val LocalNetMergeUi = staticCompositionLocalOf<NetMergeUi?> { null }

@Composable
private fun netLabel(kind: String): String = stringResource(
    when (kind) {
        "wifi" -> Res.string.net_merge_wifi
        "cellular" -> Res.string.net_merge_cellular
        else -> Res.string.net_merge_ethernet
    },
)

/**
 * The home-screen net-merge card: toggle (default off), Wi-Fi /
 * mobile presence + expected share, split-evenly switch, and the
 * honest per-connection-not-bonding note. Renders nothing on
 * platforms without per-network sockets.
 */
@Composable
fun NetMergeHomeCard(modifier: Modifier = Modifier) {
    val ui = LocalNetMergeUi.current ?: return
    if (!LocalPlatform.current.supportsNetMerge) return
    val snap by NetMergeState.snapshot.collectAsStateWithLifecycle()
    // Probe each network's public IP/ISP as soon as merging is on
    // (or running): the lines below are on this card in every home
    // design — Bento/Glass have no connection-detail section, so
    // v18 never probed or showed them there at all.
    LaunchedEffect(ui.enabled, snap.running) {
        if (ui.enabled || snap.running) NetMergeState.requestProbe?.invoke(false)
    }
    // Idle snapshot shares are bandwidth-weighted; with split-evenly
    // on (and no session running yet) preview the even split the
    // controller will actually use.
    fun displayShare(net: NetMergeState.Net): Int =
        if (ui.splitEvenly && !snap.running && snap.presentCount > 0) {
            (100 + snap.presentCount / 2) / snap.presentCount
        } else {
            net.sharePercent
        }
    Surface(
        shape = RoundedCornerShape(22.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        tonalElevation = 3.dp,
        modifier = modifier.fillMaxWidth(),
    ) {
        Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(
                        text = stringResource(Res.string.net_merge),
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = stringResource(Res.string.net_merge_networks_sum),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Switch(
                    checked = ui.enabled,
                    onCheckedChange = { on -> ui.onChange(on, ui.splitEvenly) },
                )
            }
            // Presence + share lines (labels are localized).
            listOf(snap.wifi, snap.cellular, snap.ethernet)
                .filter { it.present || it.kind != "ethernet" }
                .forEach { net ->
                    Row(
                        Modifier.fillMaxWidth().padding(top = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = netLabel(net.kind),
                            style = MaterialTheme.typography.bodySmall,
                            fontWeight = FontWeight.Medium,
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.width(110.dp),
                            maxLines = 1,
                        )
                        Text(
                            text = if (!net.present) {
                                stringResource(Res.string.net_merge_absent)
                            } else {
                                stringResource(Res.string.net_merge_present) +
                                    if (ui.enabled || snap.running) {
                                        " · " + stringResource(
                                            Res.string.net_merge_share,
                                            displayShare(net).toString(),
                                        ) + if (snap.running && net.measuredSharePercent > 0) {
                                            " · " + stringResource(
                                                Res.string.net_merge_measured_share,
                                                net.measuredSharePercent.toString(),
                                            )
                                        } else {
                                            ""
                                        }
                                    } else {
                                        ""
                                    }
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                        )
                    }
                    if (net.present && (ui.enabled || snap.running)) {
                        Text(
                            text = when {
                                net.publicIp != null -> ltrIsolate(
                                    net.publicIp + (net.isp?.let { " · $it" } ?: ""),
                                )
                                net.probing -> stringResource(Res.string.net_merge_probing)
                                net.probeFailed -> stringResource(Res.string.net_merge_probe_failed)
                                else -> "—"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(start = 110.dp, top = 1.dp),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            if (ui.enabled) {
                Spacer(Modifier.height(8.dp))
                HorizontalDivider()
                Row(
                    Modifier.fillMaxWidth().padding(top = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = stringResource(Res.string.net_merge_split_evenly),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f),
                    )
                    Switch(
                        checked = ui.splitEvenly,
                        onCheckedChange = { even -> ui.onChange(true, even) },
                    )
                }
                if (snap.presentCount < 2) {
                    Text(
                        text = stringResource(Res.string.net_merge_one_network),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                        modifier = Modifier.padding(top = 6.dp),
                    )
                }
                Text(
                    text = stringResource(Res.string.net_merge_sum),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 6.dp),
                )
            }
        }
    }
}

/**
 * Merged-networks section for the connection detail sheet/panel:
 * each present physical network with its own public IP + ISP
 * (probed off-tunnel on a bound socket), expected share, and —
 * while a merged session runs — measured picks/bytes as proof.
 * Opening the sheet triggers the probe (cached per network).
 */
@Composable
fun NetMergeNetworksSection(modifier: Modifier = Modifier) {
    if (!LocalPlatform.current.supportsNetMerge) return
    val snap by NetMergeState.snapshot.collectAsStateWithLifecycle()
    LaunchedEffect(Unit) {
        NetMergeState.requestProbe?.invoke(false)
    }
    val nets = listOf(snap.wifi, snap.cellular, snap.ethernet).filter { it.present }
    if (nets.isEmpty()) return
    Column(modifier.fillMaxWidth()) {
        Text(
            text = stringResource(Res.string.net_merge_networks),
            style = MaterialTheme.typography.titleSmall,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface,
        )
        Text(
            text = stringResource(Res.string.net_merge_networks_sum),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(top = 2.dp, bottom = 6.dp),
        )
        nets.forEach { net ->
            Row(
                Modifier.fillMaxWidth().padding(vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        text = netLabel(net.kind) +
                            if (snap.running) {
                                " · " + stringResource(
                                    Res.string.net_merge_share,
                                    net.sharePercent.toString(),
                                ) + if (net.measuredSharePercent > 0) {
                                    " · " + stringResource(
                                        Res.string.net_merge_measured_share,
                                        net.measuredSharePercent.toString(),
                                    )
                                } else {
                                    ""
                                }
                            } else {
                                ""
                            },
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                    )
                    Text(
                        text = when {
                            net.publicIp != null -> ltrIsolate(
                                net.publicIp + (net.isp?.let { " · $it" } ?: ""),
                            )
                            net.probing -> stringResource(Res.string.net_merge_probing)
                            net.probeFailed -> stringResource(Res.string.net_merge_probe_failed)
                            else -> "—"
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                    if (snap.running && net.picks > 0) {
                        Text(
                            text = ltrIsolate(
                                "${net.picks} conn · ↓${formatBytes(net.bytesDown)} " +
                                    "↑${formatBytes(net.bytesUp)}",
                            ),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                        )
                    }
                }
                if (net.probing && net.publicIp == null) {
                    Spacer(Modifier.width(8.dp))
                    CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                }
            }
        }
    }
}

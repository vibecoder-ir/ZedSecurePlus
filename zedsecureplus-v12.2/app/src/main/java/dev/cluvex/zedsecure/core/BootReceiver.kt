package dev.cluvex.zedsecure.core

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import dev.cluvex.zedsecure.core.AppLog as Log
import androidx.core.content.ContextCompat
import dev.cluvex.zedsecure.ZedSecureApp
import dev.cluvex.zedsecure.domain.model.RunMode

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val container = (context.applicationContext as ZedSecureApp).container
        val settings = container.settingsRepository.settings.value
        SubscriptionUpdateScheduler.sync(context, settings, container.configRepository.subscriptions.value)

        // Domain/IP kill switch resumes blocklist-only mode at boot
        // when the main VPN is not auto-connecting (single VPN
        // interface: auto-connect hands off and merges the list).
        val killLists = if (settings.domainKillSwitchEnabled) {
            dev.cluvex.zedsecure.domain.config.DomainKillSwitch.listsOf(
                settings.domainKillSwitchDomains,
                settings.domainKillSwitchIps,
            )
        } else {
            dev.cluvex.zedsecure.domain.config.DomainKillSwitch.Lists()
        }
        if (!settings.autoConnectOnBoot) {
            if (killLists.isNotEmpty && VpnService.prepare(context) == null) {
                AndroidVpn.startBlocklist(context)
            }
            return
        }
        val active = container.configRepository.activeProfile() ?: return

        if (active.isSystemIkev2) return

        if (settings.runMode != RunMode.ProxyOnly && VpnService.prepare(context) != null) {
            Log.i(TAG, "auto-connect skipped: VPN permission not granted")
            return
        }
        runCatching {
            ContextCompat.startForegroundService(
                context,
                Intent(context, ZedVpnService::class.java)
                    .putExtra(VpnManager.EXTRA_COMMAND, VpnManager.CMD_START_ACTIVE),
            )
        }.onFailure { Log.w(TAG, "auto-connect at boot failed to start the service", it) }
    }

    private companion object {
        const val TAG = "BootReceiver"
    }
}

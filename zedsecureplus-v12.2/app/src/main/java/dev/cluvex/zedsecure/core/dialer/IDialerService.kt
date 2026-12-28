// Ported from PattNG (https://github.com/patterniha/PattNG), GPL-3.0.
// Adapted for ZedSecure: package, logging (AppLog) and VPN socket protection.
package dev.cluvex.zedsecure.core.dialer

import android.content.Context

interface IDialerService {
    fun start(context: Context, dialerAddr: String)
    fun stop()
}
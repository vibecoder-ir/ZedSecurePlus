package dev.cluvex.zedsecure.domain.config

/**
 * MLMVPN v1.2.49 engine survey for ZedSecurePlus v7.
 * Source: github.com/mlmvpn/mlmvpn_android tag v1.2.49 (GPLv3 + §7
 * attribution term — credit "mlmvpn" wherever these engines are shown to
 * the user, e.g. About screen) and t.me/mlmvpn (channel was already on
 * 1.2.57 when checked; newer proprietary methods — Zapret 2, Prism,
 * Titan, Pulse X, Jumping — are NOT in the 1.2.49 source and are not
 * ported or claimed here).
 *
 * Only engines Plus did not already have and that can run honestly
 * without MLM's servers, accounts or prebuilt native cores were added
 * (see MlmMtProtoProxy, MlmAdaptivePlanner, MlmFreeSources). Everything
 * else is either already in Plus or listed in [BLOCKED] with the reason.
 * Persian texts below are the UI descriptions: what it is, how to
 * connect, when to use it.
 */
object MlmEngineCatalog {

    data class EngineInfo(
        val id: String,
        val titleFa: String,
        val whatFa: String,
        val howFa: String,
        val whenFa: String,
    )

    val ADDED: List<EngineInfo> = listOf(
        EngineInfo(
            id = "mlm_mtproto",
            titleFa = "پروکسی تلگرام (MTProto)",
            whatFa = "پروکسی مخصوص خودِ تلگرام است، نه VPN کل گوشی. فقط ترافیک تلگرام از آن رد می‌شود و بقیه برنامه‌ها مستقیم می‌مانند.",
            howFa = "لینک tg://proxy یا t.me/proxy را وارد کن یا QR آن را اسکن کن؛ بعد با یک لمس داخل تلگرام فعالش کن. سکرتِ ee یعنی Fake-TLS و دامنه جعلی داخل خود سکرت است.",
            whenFa = "وقتی فقط تلگرام بسته است و نمی‌خواهی کل گوشی را روی VPN ببری، یا VPN اصلی‌ات قطع شده و فقط پیام‌رسانی لازم داری.",
        ),
        EngineInfo(
            id = "mlm_flux_mae",
            titleFa = "انتخاب هوشمند مسیر (FLUX/MAE)",
            whatFa = "پروتکل تازه‌ای نیست؛ روی همان کانفیگ‌های خودت کار می‌کند. برای هر شبکه یاد می‌گیرد کدام مسیر واقعاً جواب داده، کشور و نسخه IP دلخواهت را نگه می‌دارد و اگر کلادفلر روی خطت بریده باشد، مسیرهای کلادفلری را اصلاً امتحان نمی‌کند.",
            howFa = "کشور خروجی و IPv4/IPv6 را انتخاب کن و وصل شو؛ رتبه‌بندی از تست واقعی و سابقه همان شبکه ساخته می‌شود و برنده بی‌دلیل عوض نمی‌شود.",
            whenFa = "وقتی چند کانفیگ داری و هر بار یکی‌شان کار می‌کند، یا بین وای‌فای و دیتا جابه‌جا می‌شوی و نمی‌خواهی دستی تست بگیری.",
        ),
        EngineInfo(
            id = "mlm_free_sources",
            titleFa = "کانفیگ رایگان عمومی (NPV/FreeConfig)",
            whatFa = "فهرست آماده لینک‌های اشتراک عمومی گیت‌هاب است که کانفیگ رایگان VLESS/VMess/Trojan/Shadowsocks می‌دهند. سرورها دست غریبه‌هاست؛ برای کار حساس نیست.",
            howFa = "یک منبع را انتخاب کن تا کانفیگ‌هایش وارد شود، بعد تست واقعی بگیر؛ کانفیگی که مرده باشد سه روز کنار گذاشته می‌شود تا دوباره جلویت نیاید.",
            whenFa = "وقتی هیچ کانفیگ شخصی نداری و یک راه موقت می‌خواهی، یا همه مسیرهای اصلی‌ات هم‌زمان خوابیده‌اند.",
        ),
        EngineInfo(
            id = "mlm_anti_sanction",
            titleFa = "ضدتحریم دامنه‌ای",
            whatFa = "فقط دامنه‌های تحریمی (مثل جمینای و چت‌جی‌پی‌تی) از خروجی خارجی خودت رد می‌شوند و بقیه اینترنت مستقیم و با سرعت کامل می‌ماند؛ TLS تا خود سایت دست‌نخورده می‌رسد.",
            howFa = "یک کانفیگ خروجی خارجی انتخاب کن و فهرست دامنه‌ها را ویرایش کن؛ قانون مسیریابی خودکار ساخته می‌شود.",
            whenFa = "وقتی سایت به‌خاطر IP ایران راهت نمی‌دهد ولی فیلتر نیست و نمی‌خواهی برایش کل گوشی را VPN کنی.",
        ),
    )

    /** engine -> why it was not added in v7 (already present, or blocked). */
    val NOT_ADDED: Map<String, String> = mapOf(
        "xray/v2ray (VLESS/VMess/Trojan/SS, REALITY/WS/gRPC/XHTTP)" to "already: patterniha merged xray + sing-box",
        "WARP/MASQUE/WireGuard/WARP-in-WARP (Aether)" to "already: AetherProfile",
        "AmneziaWG/WireGuard/Hysteria2 free" to "already: AmneziaFree/AwgConfig",
        "FENIX (Firefox VPN)" to "already: Firefox profile",
        "Proton / Windscribe" to "already: Proton.kt / Windscribe.kt",
        "Outline (ss:// keys)" to "already: ConfigParser shadowsocks",
        "OpenVPN / TunnelBear / .ovpn" to "already: OvpnConfig via sing-box (MLM ships openvpn3 native, not in repo)",
        "Psiphon / Tor+bridges / Geph / Lantern" to "already: dedicated profiles/controllers",
        "SNI anti-filter + ECH (rstaspoof)" to "already: SniSpoofProfile",
        "MITM domain fronting" to "already: v6 MITM work",
        "GST / MasterHttpRelay / Zyrln (Apps Script)" to "already: AppsScriptProfile (v6)",
        "VPN Gate" to "already: VpnGate (OpenVPN list); MLM SoftEther variant needs native core absent from repo",
        "Quick Connect / Iran configs / clean-IP scanner" to "already: AutoSelect + subscription/ping tooling; MLM pool needs MLM server",
        "URnetwork" to "feasible: official MPL-2.0 Android AAR (com.bringyour.sdk, ~37MB, not on Maven Central), per-user instant account free 30GiB/day; needs AAR vendoring + TUN IoLoop or own SOCKS bridge - planned, not faked in v12",
        "F-Secure Freedome/VPN" to "blocked legitimately: paid My F-Secure account, no public API/SDK/config export (staff: configs not distributed); official app only or B2B partner contract - no fake connect",
        "RiseupVPN/CalyxVPN" to "feasible only via LEAP/Bitmask GPL-3.0 fork (dynamic gateway/cert provisioning, no .ovpn import); Calyx liveness unverified - not in v12",
        "GitHub Tunnel" to "blocked: runs exit on GitHub Actions runner under user account; ToS/account-ban risk, broker server required",
        "Cloudflare panels (BPB/EDG/Spider/Netra/Nova/Gozargah/Nahan/MLM/Config Studio/SubGen)" to "blocked: need CF account token + Worker deploy/management layer Plus lacks; configs they emit already import as subscriptions",
        "Telegram proxy deployer (own Cloudflare)" to "blocked: same CF deploy layer; link profile added instead (MlmMtProtoProxy)",
        "Game Booster / Scout / Arena / CF Doctor / CFNet" to "partial: ranking/scoring logic folded into MlmAdaptivePlanner; full probers/crowd stats need MLM servers + native probes",
        "Gereh messenger" to "blocked/out of scope: whole Telegram-fork + Rust core, not a VPN engine",
        "Zapret2/Prism/Titan/PulseX/Jumping (channel 1.2.53-1.2.57)" to "blocked: not in v1.2.49 source; proprietary/paid, no code to port",
    )
}

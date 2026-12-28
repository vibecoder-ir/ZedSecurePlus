package dev.cluvex.zedsecure.domain.config

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray

/**
 * NPV / FreeConfig source catalog + anti-sanction split rule, from the
 * MLMVPN v1.2.49 survey (github.com/mlmvpn/mlmvpn_android, GPLv3 +
 * attribution term; credit: mlmvpn).
 *
 * NPV in MLM is not a protocol: standard links run on the normal Xray
 * service, native NPV-Tunnel files are handed to that app undecrypted,
 * and the engine's real work is harvesting public config lists and
 * Telegram channels, then testing/pruning them. Plus already imports and
 * tests subscription links, so only the public source list is ported
 * (same public raw.githubusercontent lists, checked by MLM 2026-10-18/19;
 * re-verify before shipping — these lists rot). Imported configs are
 * strangers' servers: the UI must warn exactly like VpnGate.WARNING.
 *
 * Anti-sanction in MLM sends only sanctioned domains through the user's
 * own Cloudflare Worker egress; everything else stays direct. Plus can
 * express that today as an xray routing rule over an existing profile,
 * so [antiSanctionRule] builds that fragment. The domain list here is a
 * short seed written for Plus, not MLM's bundled list; users extend it.
 */
object MlmFreeSources {

    data class Source(val name: String, val url: String)

    val WARNING_FA =
        "این کانفیگ‌ها رایگان و عمومی‌اند و سرورشان دست غریبه‌هاست؛ صاحب سرور می‌تواند " +
            "ببیند به کجا وصل می‌شوی و هرچه بدون HTTPS بفرستی را بخواند. برای کار حساس استفاده نکن."

    val SOURCES: List<Source> = listOf(
        Source("barry-far", "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt"),
        Source("V2RayRoot VLESS", "https://raw.githubusercontent.com/V2RayRoot/V2RayConfig/main/Config/vless.txt"),
        Source("V2RayRoot VMess", "https://raw.githubusercontent.com/V2RayRoot/V2RayConfig/main/Config/vmess.txt"),
        Source("V2RayRoot Trojan", "https://raw.githubusercontent.com/V2RayRoot/V2RayConfig/main/Config/trojan.txt"),
        Source("V2RayRoot Shadowsocks", "https://raw.githubusercontent.com/V2RayRoot/V2RayConfig/main/Config/shadowsocks.txt"),
        Source("Epodonios", "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt"),
        Source("mahdibland", "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt"),
        Source("ALIILAPRO", "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/sub.txt"),
        Source("MatinGhanbari", "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt"),
        Source("MhdiTaheri", "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/mix"),
        Source("SoliSpirit", "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/all_configs.txt"),
        Source("youfoundamin (Iran)", "https://raw.githubusercontent.com/youfoundamin/V2rayCollector/main/mixed_iran.txt"),
        Source("Surfboardv2ray TGParse", "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/mixed"),
        Source("NiREvil SSTime", "https://raw.githubusercontent.com/NiREvil/vless/main/sub/SSTime"),
        Source("10ium HighSpeed", "https://raw.githubusercontent.com/10ium/free-config/main/HighSpeed.txt"),
        Source("Rayan-Config", "https://raw.githubusercontent.com/Rayan-Config/C-Sub/main/configs/proxy.txt"),
        Source("Mahdi0024", "https://raw.githubusercontent.com/Mahdi0024/ProxyCollector/master/sub/proxies.txt"),
        Source("hans-thomas", "https://raw.githubusercontent.com/hans-thomas/v2ray-subscription/master/servers.txt"),
        Source("peasoft NoMoreWalls", "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_raw.txt"),
        Source("MrPooyaX", "https://raw.githubusercontent.com/MrPooyaX/VpnsFucking/main/Shenzo.txt"),
        Source("Danialsamadi", "https://raw.githubusercontent.com/Danialsamadi/v2go/main/AllConfigsSub.txt"),
        Source("AzadNet", "https://raw.githubusercontent.com/AzadNetCH/Clash/main/AzadNet.txt"),
        Source("ShatakVPN ConfigForge", "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/all.txt"),
        Source("Pawdroid", "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub"),
    )

    /** A config that failed a real proxied test stays out this long (MLM: 3 days). */
    const val DEAD_FOR_MS: Long = 3L * 24 * 3_600_000

    fun isDead(failedAtMs: Long, nowMs: Long): Boolean =
        failedAtMs > 0 && nowMs - failedAtMs < DEAD_FOR_MS

    /** Seed of commonly geo-blocked services; user-extensible in the UI. */
    val ANTI_SANCTION_SEED: List<String> = listOf(
        "gemini.google.com", "aistudio.google.com", "notebooklm.google.com",
        "chatgpt.com", "openai.com", "claude.ai", "anthropic.com",
        "copilot.microsoft.com", "bing.com", "spotify.com",
        "docker.com", "hub.docker.com", "registry-1.docker.io",
        "npmjs.com", "pypi.org", "huggingface.co",
    )

    /**
     * One xray routing rule: [domains] (and subdomains) go to
     * [outboundTag] — the user's own foreign-exit profile — while the
     * caller's later rules keep everything else on its normal path.
     * Returns null for an empty/invalid domain list instead of a rule
     * that would silently match nothing or everything.
     */
    fun antiSanctionRule(domains: List<String>, outboundTag: String): JsonObject? {
        val clean = domains.map { it.trim().lowercase().removePrefix("*.") }
            .filter { it.isNotEmpty() && '.' in it && it.none { ch -> ch.isWhitespace() || ch == '/' } }
            .distinct()
        if (clean.isEmpty() || outboundTag.isBlank()) return null
        return buildJsonObject {
            put("type", "field")
            putJsonArray("domain") {
                clean.forEach { add(kotlinx.serialization.json.JsonPrimitive("domain:$it")) }
            }
            put("outboundTag", outboundTag)
        }
    }

    /** The seed as a ready rule array for a config builder to splice in. */
    fun antiSanctionSeedRules(outboundTag: String): JsonArray =
        buildJsonArray { antiSanctionRule(ANTI_SANCTION_SEED, outboundTag)?.let { add(it) } }
}

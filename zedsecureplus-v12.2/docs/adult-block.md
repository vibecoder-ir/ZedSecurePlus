# Adult block — absolute, always on

There is **no toggle**. No setting, ruleset switch, profile field or raw
config can disable it; every builder injects it unconditionally
(`domain/config/AdultBlock.kt` is the single source of the lists).

## Layers (fail-closed, each works without the others)

1. `geosite:category-porn` — Xray only, emitted only when the geo files
   are present **and** carry the code (a missing code would stop the
   core from loading the whole config).
2. Keyword / token-regex domain rules — always emitted. Ambiguous words
   (`sex`, `adult`, `cock`, `dick`, `anal`, …) match only as a whole
   token, so `essex`, `sextant`, `peacock`, `cocktail`, `adultswim`,
   `analysis` pass. Unambiguous substrings (`porn`, `hentai`, `xxx`,
   known tube-site names) are plain keywords. Adult TLDs
   (`.xxx/.adult/.porn/.sex`) are covered.
3. Cloudflare for Families DoH (`family.cloudflare-dns.com`, pinned to
   1.1.1.3/1.0.0.3) forced for **every** resolver the app controls:
   remote/direct/per-server DNS settings are ignored in
   `XrayJsonBuilder.dns()`, raw-JSON `dns.servers` addresses are
   rewritten, sing-box `dns.servers`/`final`/`domain_resolver` are
   replaced, DoH-only profiles and engine fronts ignore their chosen
   resolver, `DnsGuard` lookups use family DoH only.

## Coverage by path

| Path | Block rule | Family DNS |
|---|---|---|
| Xray links/chains/autoselect/sing-box fragments (SingBoxConvert)/IKEv2-on-sing-box/WsTunnel | first routing rule in `assemble()`, ahead of per-app lanes, user rulesets, direct/bypass-Iran, egress | `dns()` forced |
| Per-app lanes | Xray first rule (before lane `inboundTag` rules) + reject in `PerAppFront` before package lanes | lane Xray DNS + front DNS family |
| Raw JSON / Serverless (normalizeRawJson) | prepended first, own `zed-adult-block` blackhole, sniffing forced on local inbounds | servers rewritten, port-53 hijack into DNS module, DNS-module routed via proxy |
| Native sing-box config | reject after guard/sniff/hijack-dns prelude in `SingBoxConfigs.applyAdultBlock` (prepare device/desktop + `guardForDevice`, idempotent) | family DoH (+ family-IP bootstrap), detour preserved |
| Aether/Psiphon/Lantern/Geph/Tor/SSH/Firefox/DnsTunnel/MasterDns/Rakhsh | inherit via `buildEngineFront` → `assemble()`; Aether egress inbound sniffed, block rule ahead of egress rule | engine-front DNS forced family |
| DoH-only profile | `assemble()` first rule (direct egress still blocked) | chosen DoH overridden by family |
| OpenConnect (own TUN, no routing layer) | — DNS only | TUN DNS forced to 1.1.1.3/1.0.0.3, gateway/fallback ignored |
| System IKEv2 (strongSwan) | — | **not forceable**: `Ikev2VpnProfile` has no DNS override; server-assigned DNS is used. IKEv2-on-sing-box is fully covered. |

## Known limits / follow-ups

- **TUN DNS servers in `ZedVpnService`** (not touched here — another
  worker owns that file): when local DNS is off, the user `vpnDns` is
  added to the TUN and those queries bypass the Xray DNS module; the
  non-Xray branch adds 8.8.8.8/1.1.1.1 or custom primaries (mitigated:
  engine fronts hijack port 53 into family DoH). To close fully, that
  file should add only `AdultBlock.FAMILY_DNS_IPS` (1.1.1.3/1.0.0.3),
  including the `addDnsServersFrom` fallback.
- Aether ECH lookup DNS (`AetherProfile` echDns, default
  `udp://1.1.1.1`) and Firefox account-engine internals are not user
  traffic and were left to their owners; user traffic behind them
  still passes the engine front.
- IP-literal connections and in-app DoH to a hard-coded resolver carry
  no domain to match; family DNS does not see them. Sniffing catches
  TLS/HTTP/QUIC SNI where present (ECH hides SNI).
- Domestic/LAN/endpoint names now resolve via family DoH over the
  direct outbound (split tags preserved). If `family.cloudflare-dns.com`
  is unreachable direct, those lookups fail closed (`skipFallback`)
  instead of falling back to an unfiltered resolver.
- sing-box has no geosite layer (no remote rule-set download by
  design); keyword/regex/suffix + family DoH carry it.
- Proxy-only mode: apps using the SOCKS inbound directly still hit the
  first routing rule; their DNS is resolved by the proxy server unless
  local DNS hijack applies.

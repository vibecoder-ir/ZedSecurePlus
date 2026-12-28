# Adult block — absolute, always on, routing-only

There is **no toggle**. No setting, ruleset switch, profile field or raw
config can disable it; every builder with a routing layer injects it
unconditionally (`domain/config/AdultBlock.kt` is the single source of
the lists).

**There is no filtering-DNS layer.** Adult blocking is done only by
routing geosite/keyword/regex/suffix reject rules. Where a builder
forces a resolver at all, it forces the normal, unfiltered Cloudflare
DoH (`https://cloudflare-dns.com/dns-query`, pinned to 1.1.1.1/1.0.0.1)
or keeps the config's own DNS (Serverless/MITM raw).

## Layers (fail-closed, each works without the others)

1. `geosite:category-porn` — Xray only, emitted only when the geo files
   are present **and** carry the code (a missing code would stop the
   core from loading the whole config).
2. Keyword / token-regex domain rules — always emitted. Ambiguous words
   (`sex`, `adult`, `cock`, `dick`, `anal`, …) match only as a whole
   token, so `essex`, `sextant`, `peacock`, `cocktail`, `adultswim`,
   `analysis` pass. Unambiguous substrings (`porn`, `hentai`, `xxx`,
   known tube-site names) are plain keywords. Adult TLDs
   (`.xxx/.adult/.porn/.sex`) are covered (sing-box suffixes).

## Resolver behaviour (not a filter)

- `XrayJsonBuilder.dns()` ignores remote/direct/per-server DNS settings
  and pins normal Cloudflare DoH; raw-JSON `dns.servers` addresses are
  rewritten to it by `forceCloudflareDns`; sing-box
  `dns.servers`/`final`/`domain_resolver` are replaced by
  `SingBoxConfigs.cloudflareDnsServers` (https to 1.1.1.1 with
  `tls.server_name = cloudflare-dns.com`, plus a plain-UDP bootstrap
  to 1.1.1.1); DoH-only profiles and engine fronts ignore their chosen
  resolver; `DnsGuard` lookups use normal Cloudflare DoH only.
- Serverless/MITM raw configs keep their own DNS verbatim (forcing a
  resolver into them killed DNS on the A54); only adult `dns.hosts`
  pins are stripped.
- TUN `addDnsServer` slots (`ZedVpnService`, OpenConnect) get only
  `AdultBlock.CLOUDFLARE_DNS_IPS` (1.1.1.1/1.0.0.1).

## Coverage by path

| Path | Block rule | Resolver |
|---|---|---|
| Xray links/chains/autoselect/sing-box fragments (SingBoxConvert)/IKEv2-on-sing-box/WsTunnel | first routing rule in `assemble()`, ahead of per-app lanes, user rulesets, direct/bypass-Iran, egress | `dns()` forced to normal Cloudflare DoH |
| Per-app lanes | Xray first rule (before lane `inboundTag` rules) + reject in `PerAppFront` before package lanes | lane Xray DNS + front DNS, normal Cloudflare |
| Raw JSON (normalizeRawJson) | prepended first, own `zed-adult-block` blackhole, sniffing forced on local inbounds | servers rewritten to normal Cloudflare DoH, port-53 hijack into DNS module |
| Serverless/MITM raw | prepended first, own blackhole, sniffing forced | config's own DNS kept; adult host pins stripped |
| Native sing-box config | reject after guard/sniff/hijack-dns prelude in `SingBoxConfigs.applyAdultBlock` (prepare device/desktop + `guardForDevice`, idempotent) | normal Cloudflare DoH (+ 1.1.1.1 bootstrap), detour preserved |
| Aether/Psiphon/Lantern/Geph/Tor/SSH/Firefox/DnsTunnel/MasterDns/Rakhsh | inherit via `buildEngineFront` → `assemble()`; Aether egress inbound sniffed, block rule ahead of egress rule | engine-front DNS forced to normal Cloudflare |
| DoH-only profile | `assemble()` first rule (direct egress still blocked) | chosen DoH overridden by normal Cloudflare |
| Domain kill switch (blocklist-only) | adult reject + kill-switch reject in the local TUN front | DNS hijacked into normal Cloudflare DoH, direct detour |
| OpenConnect (own TUN, no routing layer) | — **no adult rule can run on this path** | TUN DNS forced to 1.1.1.1/1.0.0.1, gateway/fallback ignored |
| System IKEv2 (strongSwan) | — no routing layer; `StartPlanner` forces the sing-box form (adult reject) or fails closed | sing-box form: normal Cloudflare DoH |

## Known limits

- OpenConnect has no domain-routing layer, so with normal DNS the
  adult block does not apply there. This is stated in its log line,
  not hidden.
- Aether ECH lookup DNS (`AetherProfile` echDns, default
  `udp://1.1.1.1`) and Firefox account-engine internals are not user
  traffic; user traffic behind them still passes the engine front.
- IP-literal connections and in-app DoH to a hard-coded resolver carry
  no domain to match. Sniffing catches TLS/HTTP/QUIC SNI where present
  (ECH hides SNI).
- Domestic/LAN/endpoint names resolve via normal Cloudflare DoH over
  the direct outbound (split tags preserved, `skipFallback`).
- sing-box has no geosite layer (no remote rule-set download by
  design); keyword/regex/suffix reject carries it.
- Proxy-only mode: apps using the SOCKS inbound directly still hit the
  first routing rule; their DNS is resolved by the proxy server unless
  local DNS hijack applies.

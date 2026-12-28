# Per-app config routing — plan (branch per-app-routing)

Goal: YouTube app -> config A, Muse app -> config B, everything else ->
the active/default config. Prepared 2026-12-27; clean build has priority,
nothing here is wired into the start path yet.

## What exists today (verified in code)

- Domain -> profile routing is complete: RoutingScreen/RuleEditSheet,
  ConfigRepository.resolveRuleOutbounds (profile:<id> -> linkServer),
  XrayJsonBuilder.assemble builds named multi-outbounds + routing.rules.
  Limit: only standardLink profiles; chain/Aether/Psiphon/sing-box-only
  profiles silently fall back to "proxy" (resolveOutboundTag).
- Per-app today is only in/out of tunnel: PerAppProxyScreen +
  ZedVpnService.applyAppRules (addAllowed/DisallowedApplication) +
  FlowGuard (hev FlowCheck, getConnectionOwnerUid, allow/deny Boolean).
- TUN carriers: hev-socks5-tunnel (prebuilt .so in jniLibs, NO source in
  repo; yaml has exactly one socks5 upstream; FlowCheck returns Boolean)
  and zeptun (also single socksPort, no owner check at all — split
  tunneling already forces hev, ZedVpnService:313).
- SingBoxEngine already runs libbox with a full PlatformInterface:
  openTun (autoRoute, include/exclude packages) and findConnectionOwner
  (getConnectionOwnerUid). SingBoxConfigs.guardForDevice already emits a
  package_name route rule. So sing-box per-app routing needs no new native
  code and compiles in the existing CI.

## Chosen route: sing-box TUN front + Xray behind (least risk)

Only while perAppAssignments is non-empty AND the main profile is a
standard Xray-kind profile:

1. Xray starts as today, plus one extra loopback SOCKS inbound per
   assigned profile (BuildOptions.appInbounds, done in this branch),
   each pinned by an inboundTag routing rule — placed first, so the
   explicit app choice wins over domain rules — to that profile's
   ruleOutbounds entry (tag profile:<id>, same resolution as domain
   rules; add assigned profiles into the ruleOutbounds map in
   StartPlanner.buildOptions).
2. Instead of hev/zeptun bridge(), SingBoxEngine starts with
   PerAppFront.build(lanes, defaultXrayPort): sing-box owns the TUN,
   route rules package_name -> socks outbound to that lane's Xray
   inbound, final -> main Xray SOCKS inbound. Domain rules, dialMode,
   finalMask, Browser Dialer, chaining all stay in Xray, unchanged.
3. Fail-closed: if the sing-box front fails to start, stop with an
   error. Never silently fall back to hev (that would send assigned
   apps through the default config = leak of intent). Same for
   Android < Q (no getConnectionOwnerUid): feature disabled in UI.
4. Ports: allocate lane ports with LocalPortPicker, away from
   10808/10809 (ported()/withLocalPorts only remaps those two, app
   inbounds survive untouched — verified). localAuth: app inbounds are
   loopback noauth like the main inbound before secureXray; if
   localAuth is on, extend LocalProxyAuth.secureXray to cover app-in-*
   tags and give PerAppFront socks outbounds the same user/pass.

Rejected: extending hev FlowCheck to return a port — needs rebuilding
the native .so from source that is not in this repo (hev-socks5-tunnel
upstream + JNI signature change), highest risk, no CI path today.
Rejected: converting assigned profiles to sing-box outbounds
(SingBoxConvert) — loses dialMode/tcpUserTimeout/finalMask/Browser
Dialer and hits SingBoxConvert blockers; hybrid keeps Xray features.

## Done in this branch (preparatory, unwired)

- AppSettings.perAppAssignments: Map<package, profileId> (empty = off)
- SettingsRepository persistence, key per_app_assign ("pkg=profileId")
- XrayJsonBuilder.BuildOptions.appInbounds + AppInbound; assemble()
  emits the inbounds and first-position inboundTag rules
- PerAppFront.lanes()/build(): sing-box front config JSON

## Remaining wiring (after clean build is phone-verified)

1. StartPlanner.buildOptions: merge assigned profiles into
   ruleOutbounds; compute lanes + appInbounds; expose lanes to service.
   Only for KIND_XRAY standard profiles; other kinds (Aether, sing-box
   main, chain, Psiphon...) keep today's path and UI shows why.
2. ZedVpnService.startXray: if lanes non-empty, start Xray, then
   SingBoxEngine with PerAppFront config instead of bridge(); stop
   path must stop singBox too (stopEverything already handles singBox
   field — reuse it, check double-stop). Per-app in/out lists
   (applyAppRules) must include assigned packages in the tunnel.
3. UI: PerAppProxyScreen — per app a config picker (reuse RuleEditSheet
   profile list, standardLink only) writing perAppAssignments; show
   lane status; warn when main profile kind disables the feature.
4. Rebase this branch onto the PattNG patch (XrayJsonBuilder overlap
   is small: BuildOptions field + assemble inbounds/rules).

## Risks

- DNS: no hijack-dns in the front (deliberate). App DNS flows follow
  the package rule into that lane's Xray inbound -> existing localDns.
  Verify no DNS leak per app; system resolver UID (1051) flows are
  unattributed and take the default lane — apps using the system
  resolver via VPN DNS server still land in Xray DNS handling, but
  per-app DNS separation is best-effort there. Test explicitly.
- UDP/QUIC: sing-box socks outbound + Xray socks inbound udp=true;
  YouTube QUIC must be tested (fallback to TCP is acceptable, leak is
  not). UDP for unassigned apps unchanged in behaviour, new carrier.
- Carrier change: sing-box TUN stack vs hev — speed/battery/IPv6/MTU
  differences; strict_route on. Only active with assignments.
- Assigned profile deleted/unresolvable: lane must drop with a visible
  warning, app falls to default (never direct).
- Self package: excluded from lanes (loop), same as FlowGuard.

## Test plan (phone, A54)

1. Assign YouTube->A (US), Muse->B, default C. Check exit IP inside
   each app (ip site in-app / Muse connection info) + a browser = C.
2. DNS leak test per app; QUIC/UDP test (YouTube playback, call app).
3. Kill config A server: YouTube fails, Muse/browser unaffected, no
   direct leak (airplane-mode style check with packet capture app).
4. Toggle assignments off -> back to hev path, same behaviour as clean
   build. Restart/reconnect/network switch keeps lanes.
5. Domain rule + app assignment conflict: app lane wins (documented).

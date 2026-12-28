# Net-merge (v18)

Home-screen toggle **Merge Wi-Fi + mobile data** (default OFF), also mirrored
in Settings. When on and you connect, the chosen config's outgoing
connections are balanced across Wi-Fi + mobile data (+ ethernet when present)
instead of riding only Android's default network.

## How it works

Pure-Kotlin equivalent of the net-merge/android approach (MIT; see NOTICE),
without its Go/gVisor core:

1. `ConnectivityManager.requestNetwork` for Wi-Fi, cellular and ethernet
   separately (`NetMergeController`). A request keeps that network up even
   when it is not the default, so mobile data stays connected beside Wi-Fi
   instead of being parked.
2. A loopback SOCKS5 balancer (TCP CONNECT + UDP ASSOCIATE) on
   `127.0.0.1:<free port>`.
3. The chosen config is rewritten to dial through the balancer
   (`NetMergeConfig`): Xray gets a socks outbound tagged `zed-netmerge` and
   `streamSettings.sockopt.dialerProxy=zed-netmerge` on its proxy outbounds;
   sing-box gets `detour=zed-netmerge`. Per-app lanes keep their own configs;
   direct/block/dns/fragment/serverless outbounds and already-chained hops
   are left alone (their physical egress is another hop, rewritten when it
   is the main/carrier). Cross-chain balances the outer carrier.
4. Each connection picks ONE network, weighted by
   `linkDownstreamBandwidthKbps` (1 Mbps floor weight, or the home card's
   **Split evenly** switch), pins the socket with `Network.bindSocket()`
   before connect (plus `VpnService.protect`), resolves the server host on
   that network, and relays with per-network byte counters. A failed dial
   fails over to the next network once.
5. Tapping the connection card opens the detail sheet, which shows each
   merged network's own public IP + ISP. Those are probed with an HTTPS
   request on a socket bound to that physical network, bypassing the TUN
   and the config (`NetMergeProbe`, cached 5 min per network), so Wi-Fi and
   mobile show their real identities even while the tunnel exit is
   elsewhere.

## Honest limits

- **Per-connection load balancing, not bonding.** One connection rides one
  network start to finish; a single-stream download does not get faster.
  The aggregate only grows with several parallel connections (browsing,
  multi-connection downloads, many apps at once).
- **Mux must be off for spread** — mux collapses streams onto one
  connection = one network, so mux/multiplex settings are stripped from
  the merged config's outbounds (logged as `muxStripped=`).
- Engine configs that dial the physical network themselves (Aether,
  Psiphon, Tor, SSH, Lantern, Geph, Firefox, Apps Script, DNS-tunnel,
  MasterDNS, Rakhsh, OpenConnect, system IKEv2) cannot be steered and
  connect unmerged; the log says so. Fragment/serverless-only egress
  likewise cannot be steered.
- Mobile data stays awake while merged: it can consume data and battery.
  If the phone has mobile data off, or the carrier drops it beside Wi-Fi,
  only Wi-Fi carries traffic (the home card shows presence/share).
- Toggle off = config byte-identical to before v18, no network requests.

## Verifying on device

Log lines (in-app log / logcat tag `NetMerge`):

- `I/NetMerge: stage=start port=… wired kind=… outbounds=… muxStripped=…`
- `I/NetMerge: stage=networks available cellular wifi=up/…kbps/validated/share…% cellular=up/…`
- `I/NetMerge: stage=pick net=wifi|cellular share=…% dstPort=… picks=…`
  per connection — both networks should appear over a browsing session.
- `I/NetMerge: stage=stats wifi[picks=… up=… down=…] cellular[picks=… up=… down=…]`
  every 15 s and final on stop. Both byte counters growing = both
  networks really carried tunnel traffic.
- `I/NetMerge: stage=probe net=wifi ip=… isp=… ms=…` and
  `net=cellular ip=… isp=…` — different IPs/ISPs prove the per-network
  bound-socket probe bypassed the tunnel.

Then compare a multi-connection download (e.g. a speed test with several
streams, or parallel downloads) merged vs unmerged; a single-stream test
is expected to match the faster single network, not the sum.

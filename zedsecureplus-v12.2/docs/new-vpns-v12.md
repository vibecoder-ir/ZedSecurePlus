# New VPNs v12 status (honest)
- URnetwork: official MPL-2.0 Android SDK AAR exists, per-user instant account, free 30 GiB/day. Not embedded in v12: AAR ~37MB not on Maven Central, needs vendoring + TUN IoLoop/SOCKS bridge + account UX. Planned next, no fake profile.
- F-Secure Freedome/VPN: paid, no public API/SDK/WireGuard/OpenVPN config export. Legitimate use is official app only (Android single VPN) or B2B partner contract. No fake connect.
- RiseupVPN/Calyx: LEAP/Bitmask GPL-3.0, dynamic provisioning, no simple .ovpn. Not embedded; Calyx liveness unverified.
- Amnezia: import .conf WireGuard/AmneziaWG and .ovpn/Xray already supported; no free server pool.
- Outline: import ss:// keys already supported; ssconf dynamic fetch not yet; no free servers.

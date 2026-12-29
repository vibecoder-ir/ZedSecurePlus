# net-merge core (vendored)

Go Balancer/Scheduler from https://github.com/net-merge/android (MIT, see LICENSE),
vendored under `internal/engine` + `internal/nics` + `netmerge`. The upstream TUN
front-end is not used: ZedSecure owns the single Android TUN, and config outbounds
dial through this core's loopback SOCKS5 (`cmd/netmerge-socks`, shipped as
`libnetmerge.so`) via dialerProxy, so each config-server connection is pinned to
Wi-Fi or cellular with `android_setsocknetwork`.

Local additions: UDP ASSOCIATE via `Balancer.ListenUDPFlow`, per-network DNS
resolution on the pinned network, stdin/stdout control protocol for Kotlin.
Kotlin fallback balancer remains if the Go process cannot start.

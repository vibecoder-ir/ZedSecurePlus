// netmerge-socks runs the net-merge Balancer as a loopback SOCKS5 process
// (libnetmerge.so in nativeLibraryDir). Kotlin feeds networks as JSON lines
// on stdin: {"networks":[...],"auto":true} using the same shape as
// netmerge.SetNetworks plus per-network "dns". Stdout lines:
//
//	PORT <n>          once, the SOCKS5 port
//	STATS <json>      every 2s, netmerge.Stats()
//	ERR <msg>         on bad input
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"netmerge-android/netmerge"
)

type input struct {
	Networks json.RawMessage `json:"networks"`
	Auto     *bool           `json:"auto"`
}

func main() {
	port, err := netmerge.StartSocks()
	if err != nil {
		fmt.Println("ERR start:", err)
		os.Exit(1)
	}
	fmt.Println("PORT", port)
	go func() {
		for range time.Tick(2 * time.Second) {
			fmt.Println("STATS", netmerge.Stats())
		}
	}()
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var in input
		if err := json.Unmarshal(sc.Bytes(), &in); err != nil {
			fmt.Println("ERR json:", err)
			continue
		}
		if in.Auto != nil {
			netmerge.SetAutoWeights(*in.Auto)
		}
		if len(in.Networks) > 0 {
			if err := netmerge.SetNetworks(string(in.Networks)); err != nil {
				fmt.Println("ERR networks:", err)
			}
		}
	}
	netmerge.Stop()
}

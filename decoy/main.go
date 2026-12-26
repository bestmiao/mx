// mx-decoy: MX-REALITY 的自己伪装站小服务（REALITY 本体
// 用 sing-box 内核，脚本安装；本服务只监听本机作其 dest）。
//
//	mx-decoy -listen 127.0.0.1:8444 -domain ... -cert ... -key ...
//	mx-decoy version   打印版本
package main

import (
	"fmt"
	"os"
	"strings"
)

// version is the decoy release version; override at build
// time with -ldflags "-X main.version=vX.Y.Z".
var version = "v1.0.0"

func main() {
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "version", "-version", "--version":
			fmt.Println(version)
			return
		case "decoy":
			runDecoy(args[1:])
			return
		default:
			if !strings.HasPrefix(args[0], "-") {
				fmt.Fprintln(os.Stderr, "usage: mx-decoy [-listen addr -domain d -cert f -key f] | version")
				os.Exit(2)
			}
		}
	}
	runDecoy(args)
}

// mx-core: MX 内核单二进制，HTTPS + SS 两协议合并。
// 服务仍是两个独立进程隔离运行（一个崩不影响另一个）：
//
//	mx-core https -listen :443 ...   HTTPS 节点（原 px-node-server）
//	mx-core ss    -listen :9443 ...  SS 节点（原 ss-server）
//
// 旧部署兼容：无子命令时按程序名判定（px-node-server→https、
// ss-server→ss），旧 unit 不改也能直接换二进制迁移。
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	httpsserver "mxevo/server"
	"ss"
)

func main() {
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "https":
			httpsserver.Run(args[1:])
			return
		case "ss":
			ss.Run(args[1:])
			return
		}
	}
	// 无子命令：按旧二进制名兼容迁移
	base := filepath.Base(os.Args[0])
	switch {
	case strings.Contains(base, "ss"):
		ss.Run(args)
	case strings.Contains(base, "px-node"), strings.Contains(base, "https"):
		httpsserver.Run(args)
	default:
		fmt.Fprintln(os.Stderr, "usage: mx-core https|ss [flags]")
		os.Exit(2)
	}
}

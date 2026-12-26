// mx-core: MX 内核单二进制，只留 MX-HTTPS 一个协议
// （显示名 MX-HTTPS，节点链接前缀仍 https://）。
//
//	mx-core https   -listen :443 ...  MX-HTTPS 节点
//	mx-core version                   打印核心版本
//
// 旧部署兼容：无子命令时按程序名判定（px-node-server/https
// 开头→https），旧 unit 不改也能直接换二进制迁移。SS 已移除，
// mx-core ss 直接报错退出（旧 mx-ss 服务由安装/更新/卸载脚本
// 停删清理，不再由核心提供）。
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	httpsserver "mxevo/server"
)

// version is the core release version; override at build
// time with -ldflags "-X main.version=vX.Y.Z".
var version = "v1.8.22"

func main() {
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "version", "-version", "--version":
			fmt.Println(version)
			return
		case "https":
			httpsserver.Run(args[1:])
			return
		default:
			fmt.Fprintln(os.Stderr, "usage: mx-core https|version [flags]  (MX-HTTPS)")
			os.Exit(2)
		}
	}
	// 无子命令：按旧二进制名兼容迁移
	base := filepath.Base(os.Args[0])
	switch {
	case strings.Contains(base, "px-node"), strings.Contains(base, "https"):
		httpsserver.Run(args)
	default:
		fmt.Fprintln(os.Stderr, "usage: mx-core https|version [flags]  (MX-HTTPS)")
		os.Exit(2)
	}
}

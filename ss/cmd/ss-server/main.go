// ss-server: 兼容入口，等同 mx-core ss（见 ss.Run）。
package main

import (
	"os"

	"ss"
)

func main() { ss.Run(os.Args[1:]) }

// OFMC 命令行入口（Windows：go run ./cmd/ofmc 或 go build -o ofmc.exe ./cmd/ofmc）。
package main

import (
	"os"

	fixture "example.com/defensive/task45657"
)

func main() {
	os.Exit(fixture.RunDemo())
}

package main

import (
	"fmt"
	"io"
	"log"
	"os"

	"github.com/goairix/openvpn/internal/infrastructure/pkg/buildinfo"
	gatewayruntime "github.com/goairix/openvpn/internal/infrastructure/runtime/coordinator"
)

func main() {
	log.SetOutput(io.MultiWriter(os.Stderr, gatewayruntime.AdminLogBuffer()))
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "-version", "--version":
			fmt.Println(buildinfo.FormatLine("openvpn-admin"))
			return
		case "restore":
			if err := runRestore(os.Args[2:]); err != nil {
				log.Fatal(err)
			}
			return
		}
	}
	if err := run(parseFlags()); err != nil {
		log.Fatal(err)
	}
}

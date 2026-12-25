package main

import (
	"fmt"
	"log"
	"os"

	"github.com/goairix/openvpn/internal/infrastructure/pkg/buildinfo"
)

func main() {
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

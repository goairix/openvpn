package main

import (
	"log"
	"os"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "restore" {
		if err := runRestore(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if err := run(parseFlags()); err != nil {
		log.Fatal(err)
	}
}

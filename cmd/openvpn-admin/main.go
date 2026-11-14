package main

import "log"

func main() {
	if err := run(parseFlags()); err != nil {
		log.Fatal(err)
	}
}

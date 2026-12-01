package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "version" {
		fmt.Println("anv 0.1.0-dev (experimental; incomplete)")
		return
	}
	fmt.Fprintln(os.Stderr, "ANV: operation unavailable; release gates incomplete")
	os.Exit(1)
}

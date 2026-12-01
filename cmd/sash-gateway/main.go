// Command sash-gateway runs the gateway a sharer places in front of their StashApp.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/sashapp/sash-gateway/internal/version"
)

func main() {
	showVersion := flag.Bool("version", false, "print the gateway version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version.Version)
		return
	}

	fmt.Fprintln(os.Stderr, "sash-gateway "+version.Version+": serving is not implemented yet")
	os.Exit(1)
}

// Command sash-gateway runs the gateway a sharer places in front of their StashApp.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/sashapp/sash-gateway/internal/config"
	"github.com/sashapp/sash-gateway/internal/version"
)

func main() {
	showVersion := flag.Bool("version", false, "print the gateway version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version.Version)
		return
	}

	if _, err := config.Load(os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "sash-gateway "+version.Version+": refusing to start, the configuration is unusable:")
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	fmt.Fprintln(os.Stderr, "sash-gateway "+version.Version+": serving is not implemented yet")
	os.Exit(1)
}

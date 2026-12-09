package main

import (
	"os"

	"github.com/outermachines/visor/guest"
)

func main() {
	os.Exit(visor.Main(os.Args, nil))
}

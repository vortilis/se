// main.go is the Scout binary of VorPilot Server (Server CE is
// the open core's own binary): the core's scoutmain.Main with the Server
// extension. Built from a copy of the core with this tree under internal/enterprise, as
// SCOUT_PKG=./internal/enterprise/cmd/scout.
package main

import (
	"vortilis.com/vorpilot/internal/app/scoutmain"
	"vortilis.com/vorpilot/internal/enterprise"
)

func main() {
	scoutmain.Main(enterprise.Extension())
}

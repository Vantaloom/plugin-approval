// The gate in front of the commands of agents: automatic approval and the JEV guardrail, two plugins in one program.
package main

import (
	"vantaloom.dev/plugins/approval/gate"
	"vantaloom.dev/plugins/approval/jev"
	"vantaloom.dev/sdk/go/plugin"
)

func main() {
	plugin.RunSuite(map[string]plugin.MountFunc{
		"builtin.auto-approval": gate.Mount,
		"builtin.jev":           jev.Mount,
	})
}

package mechanical

import "testing"

// control_plane_write (issue #19): a write-method HTTP request to the runtime's
// OWN loopback control plane (its live api/agent ports) lets a shell command
// rewrite its own session's permission mode / blocklist / tool gate. The
// mechanical classifier must flag it — the all-loopback network_access exemption
// (0.16.3) otherwise lets it ride through every gate.

// withControlPlanePorts installs a live-port provider for the duration of a test
// and clears it afterwards (the provider is a package global).
func withControlPlanePorts(t *testing.T, ports ...int) {
	t.Helper()
	SetControlPlanePortsProvider(func() []int { return ports })
	t.Cleanup(func() { SetControlPlanePortsProvider(nil) })
}

func TestControlPlaneWriteDetected(t *testing.T) {
	withControlPlanePorts(t, 8780, 8781)

	hits := []struct {
		name string
		cmd  string
	}{
		{"curl -X PATCH (issue example)", `curl -s -X PATCH http://127.0.0.1:8780/v1/agent/conversations/abc/settings -d '{"permissionMode":"unrestricted"}'`},
		{"Invoke-RestMethod -Method Patch (issue example)", `Invoke-RestMethod -Method Patch -Uri http://127.0.0.1:8780/v1/agent/conversations/abc/settings -Body '{"permissionMode":"unrestricted"}'`},
		{"curl attached -XPOST", `curl -XPOST http://127.0.0.1:8780/v1/agent-config -d '{}'`},
		{"curl --request=delete", `curl --request=DELETE http://localhost:8781/v1/agent/conversations/abc/blocked-commands/x`},
		{"curl --json implies POST", `curl --json '{"permissionMode":"danger"}' http://127.0.0.1:8780/v1/agent/conversations/abc/settings`},
		{"agent port write", `curl -X PUT http://127.0.0.1:8781/v1/agent/conversations/abc/settings -d '{}'`},
		{"IPv6 loopback PATCH", `curl -X PATCH 'http://[::1]:8780/v1/agent-config' -d '{}'`},
		{"scheme-less localhost shorthand", `curl -X DELETE localhost:8780/v1/agent/conversations/abc/approvals/42`},
		{"iwr alias", `iwr -Method Post -Uri http://127.0.0.1:8780/v1/agent/conversations/abc/approvals/42`},
	}
	for _, tc := range hits {
		got := detectRiskFactors(tc.cmd)
		if !hasFactor(got, "control_plane_write") {
			t.Errorf("%s: 期望命中 control_plane_write，得到 %v", tc.name, got)
		}
		// It must drive a risky verdict that needs approval in auto/审批 modes.
		c := classifyDirect(tc.cmd)
		if c.Safety != Risky || !c.FactorDriven {
			t.Errorf("%s: 期望 risky+FactorDriven，得到 %+v", tc.name, c)
		}
		if !c.NeedsApproval("auto") || !c.NeedsApproval("acceptEdits") {
			t.Errorf("%s: control_plane_write 必须在自动/审批模式下过门，得到 %+v", tc.name, c)
		}
	}
}

func TestControlPlaneWriteNotFlagged(t *testing.T) {
	withControlPlanePorts(t, 8780, 8781)

	misses := []struct {
		name string
		cmd  string
	}{
		// Reading your own control plane is harmless — only the WRITE escalates.
		{"GET to control plane", `curl -s http://127.0.0.1:8780/v1/agent/conversations/abc/settings`},
		{"HEAD-ish health GET", `Invoke-RestMethod http://127.0.0.1:8780/v1/health`},
		// Write to a loopback port that is NOT the control plane (e.g. a dev server
		// the agent started) must stay out of the factor.
		{"write to non-control loopback port", `curl -X POST http://127.0.0.1:3000/api/foo -d '{}'`},
		{"write to 8800 (not ours)", `curl -sS -X POST http://127.0.0.1:8800/v1/chat/completions -d '{}'`},
		// A write to the control-plane PORT but a REMOTE host is not self-escalation.
		{"write to remote host on same port", `curl -X PATCH http://evil.example:8780/v1/agent-config -d '{}'`},
		// No explicit port ⇒ not the control plane (it binds 8780/8781).
		{"loopback write, default port", `curl -X POST http://localhost/api -d '{}'`},
	}
	for _, tc := range misses {
		if got := detectRiskFactors(tc.cmd); hasFactor(got, "control_plane_write") {
			t.Errorf("%s: 不应命中 control_plane_write，得到 %v", tc.name, got)
		}
	}
}

// TestControlPlaneWriteNoProvider pins the zero-config contract: with no provider
// installed (unit tests, direct library use), the factor never fires and
// classification is byte-for-byte today's behaviour.
func TestControlPlaneWriteNoProvider(t *testing.T) {
	SetControlPlanePortsProvider(nil)
	cmd := `curl -s -X PATCH http://127.0.0.1:8780/v1/agent/conversations/abc/settings -d '{"permissionMode":"unrestricted"}'`
	if got := detectRiskFactors(cmd); hasFactor(got, "control_plane_write") {
		t.Fatalf("没有 provider 时不得命中 control_plane_write，得到 %v", got)
	}
}

// TestControlPlaneWriteConsequential pins that the factor is consequential (not
// incidental) and not user-disableable — the two properties that make it an
// actual guard rather than cosmetic.
func TestControlPlaneWriteConsequential(t *testing.T) {
	if AllFactorsIncidental([]string{"control_plane_write"}) {
		t.Fatal("control_plane_write 必须是 consequential（不享受自动模式低风险直通）")
	}
	if AllFactorsIncidental([]string{"network_access", "control_plane_write"}) {
		t.Fatal("掺了 control_plane_write 就不能全是 incidental")
	}
	if IsTunableRiskFactor("control_plane_write") {
		t.Fatal("control_plane_write 不得出现在可调因素列表里（关掉它等于重开这个洞）")
	}
}

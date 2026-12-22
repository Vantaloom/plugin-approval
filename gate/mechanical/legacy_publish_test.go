package mechanical

import (
	"strings"
	"testing"
)

// TestClassifyRecognizesPublishOrDeployAsRisky verifies the v4-D risk #4
// blind-spot fix: publish / deploy / self-update commands are recognized as
// RISKY (so the approval gate can fire on them) — NOT hard-rejected (so they are
// not auto-killed) and NOT silently auto-approved under acceptEdits.
func TestClassifyRecognizesPublishOrDeployAsRisky(t *testing.T) {
	cases := []string{
		"npm publish --access public",
		"pnpm publish",
		"yarn publish",
		".\\scripts\\deploy-hub.ps1 -SkipFrontend",
		"gh release create v1.0.0",
		"wails build",
		"D:\\Vantaloom\\vantaloom.cmd update --runtime-version 1.2.3",
		"vantaloom update --local",
		"docker push myimage:latest",
	}
	for _, cmd := range cases {
		c := classifyDirect(cmd)
		if c.Safety != Risky {
			t.Errorf("command %q: expected Risky, got %s (factors=%v)", cmd, c.Safety, c.RiskFactors)
			continue
		}
		if !containsFactor(c.RiskFactors, "publish_or_deploy") {
			t.Errorf("command %q: expected publish_or_deploy risk factor, got %v", cmd, c.RiskFactors)
		}
		// It must NEVER be hard-rejected (Dangerous), or the gate would
		// auto-kill it instead of routing through approval.
		if c.Safety == Dangerous {
			t.Errorf("command %q: must not be Dangerous", cmd)
		}
	}
}

// TestClassifyPublishGatesUnderAcceptEdits confirms a publish command needs
// approval even under acceptEdits, and (separately) git push without --force
// stays normal so it does not get swept up.
func TestClassifyPublishGatesUnderAcceptEdits(t *testing.T) {
	publish := classifyDirect("npm publish")
	if !publish.NeedsApproval("acceptEdits") {
		t.Fatalf("npm publish should need approval under acceptEdits")
	}
	if !publish.NeedsApproval("ask") {
		t.Fatalf("npm publish should need approval under ask (paranoid)")
	}

	// A plain `git push` (no --force) is intentionally NOT publish_or_deploy.
	push := classifyDirect("git push origin main")
	if containsFactor(push.RiskFactors, "publish_or_deploy") {
		t.Fatalf("plain git push should not be tagged publish_or_deploy, got %v", push.RiskFactors)
	}
}

func containsFactor(factors []string, want string) bool {
	for _, f := range factors {
		if strings.EqualFold(f, want) {
			return true
		}
	}
	return false
}

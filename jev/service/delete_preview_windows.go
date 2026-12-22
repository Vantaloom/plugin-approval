//go:build windows

package service

import (
	"context"

	"vantaloom.dev/plugins/approval/jev/deletepreview"
	"vantaloom.dev/sdk/go/jevrisk"
	"vantaloom.dev/sdk/go/proc"
)

// powershellPreviewer runs the legacy delete preview (deletepreview: a static analysis that refuses anything -WhatIf
// cannot contain, then -WhatIf in the command's real working directory) with the PowerShell the command tool uses
// (pwsh first, then Windows PowerShell).
type powershellPreviewer struct{ shell string }

func newPlatformDeletePreviewer() DeletePreviewer {
	for _, name := range []string{"pwsh.exe", "powershell.exe"} {
		if p, ok := proc.ResolveExecutable(name); ok {
			return powershellPreviewer{shell: p}
		}
	}
	return nil
}

func (p powershellPreviewer) Preview(ctx context.Context, command, cwd string, roots []string) (PreviewResult, bool) {
	if !deletepreview.Candidate(command) {
		return PreviewResult{}, false
	}
	res := deletepreview.Run(ctx, deletepreview.Request{Shell: p.shell, Command: command, Cwd: cwd, Roots: roots})
	if !res.Ran {
		return PreviewResult{}, false
	}
	return previewFromResult(res), true
}

// previewFromResult: the factors a preview adds (legacy gateDeletePreview) — a sensitive target (drive root, home,
// system folder) is critical; outside the workspace; a preview that did not finish (unbounded).
func previewFromResult(res deletepreview.Result) PreviewResult {
	out := PreviewResult{Text: res.Render(jevrisk.PreviewRunes), Summary: res.Summary()}
	outside := false
	for _, t := range res.Targets {
		if t.Sensitive != "" {
			out.Critical = true
		}
		if t.OutsideRoots {
			outside = true
		}
	}
	if out.Critical {
		out.Factors = append(out.Factors, "whatif_sensitive_target")
	}
	if outside {
		out.Factors = append(out.Factors, "whatif_outside_workspace")
	}
	if res.TimedOut {
		out.Factors = append(out.Factors, "whatif_unbounded")
	}
	return out
}

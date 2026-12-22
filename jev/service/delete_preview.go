package service

import "context"

// PreviewResult is one delete preview (PowerShell -WhatIf in the command's real working directory).
type PreviewResult struct {
	// Text is the rendered preview handed to JEV (the whatif_mismatch domain) and to danger reflection.
	Text string
	// Summary is the one-line "would delete N items under …" for the classification reason.
	Summary string
	// Factors are mechanical factors the preview adds: whatif_sensitive_target, whatif_outside_workspace,
	// whatif_unbounded.
	Factors []string
	// Critical: a target is a drive root, the home folder or a system folder ⇒ the caller treats the command as
	// high confidence without waiting for JEV.
	Critical bool
}

// DeletePreviewer runs the delete preview for one command; ok = false when it did not run (not a delete command,
// not PowerShell, the static analysis refused, timed out …) — never a reason to block the command.
type DeletePreviewer interface {
	Preview(ctx context.Context, command, cwd string, roots []string) (PreviewResult, bool)
}

// NewDeletePreviewer returns this machine's previewer, or nil where there is none.
func NewDeletePreviewer() DeletePreviewer {
	return newPlatformDeletePreviewer()
}

//go:build !windows

package service

// The delete preview is PowerShell -WhatIf: Windows only (legacy). Elsewhere no command is previewed.
func newPlatformDeletePreviewer() DeletePreviewer { return nil }

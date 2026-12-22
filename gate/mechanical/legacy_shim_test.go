package mechanical

// Shims that let the legacy classifier tests (ported verbatim, legacy_*_test.go) run against the v3 entry points.

const ShellToolName = "vantaloom_exec"

func legacyClassify(tool, args string) Classification {
	return legacyClassifyWithPolicy(tool, args, Policy{})
}

func legacyClassifyWithPolicy(tool, args string, policy Policy) Classification {
	return ClassifyToolCall(tool, args, RiskSystemExec, policy)
}

func classifyDirect(command string) Classification {
	return ClassifyCommand(command, Policy{})
}

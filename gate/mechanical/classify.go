// Package mechanical is the mechanical half of the command gate (L75, ported from legacy agenttools/classify.go):
// the read-only allowlist, the system-destructive hard refuse and the 19 tunable risk factors, plus the v3 tool
// table (which harness tools carry a command, and how the rest are classed).
package mechanical

import (
	"encoding/json"
	"strings"
)

// Safety is the risk level of one tool call.
type Safety int

const (
	// SafeAutoApprove: read-only, side-effect-free.
	SafeAutoApprove Safety = iota
	// Normal: typical development work (build, test, install, edit).
	Normal
	// Risky: uncertain or potentially destructive effects.
	Risky
	// Dangerous: system-destructive; always refused unless the hard refuse is switched off.
	Dangerous
)

func (s Safety) String() string {
	switch s {
	case SafeAutoApprove:
		return "safe"
	case Normal:
		return "normal"
	case Risky:
		return "risky"
	case Dangerous:
		return "dangerous"
	default:
		return "unknown"
	}
}

// Classification is the result of analysing one tool call.
type Classification struct {
	Safety      Safety
	Reason      string
	RiskFactors []string
	// FactorDriven: Safety was raised to Risky purely because detectRiskFactors matched. The auto-mode "autoLow"
	// shortcut needs it: a declared or parse-error risk is never incidental.
	FactorDriven bool
	// SemanticSource names who scored the semantic_<domain> factors: "jev" or "approvalModel".
	SemanticSource string
}

// Policy is the user-tunable half of the classifier. The zero value is the full built-in guardrail; the settings
// can only relax it.
type Policy struct {
	DisabledFactors             map[string]bool
	DisableReadOnlyAllowlist    bool
	DisableMechanicalHardRefuse bool
}

func (p Policy) factorEnabled(name string) bool {
	return len(p.DisabledFactors) == 0 || !p.DisabledFactors[name]
}

func (p Policy) filterFactors(factors []string) []string {
	if len(p.DisabledFactors) == 0 || len(factors) == 0 {
		return factors
	}
	kept := make([]string, 0, len(factors))
	for _, f := range factors {
		if p.factorEnabled(f) {
			kept = append(kept, f)
		}
	}
	return kept
}

// NeedsApproval reports whether the classification must be reviewed under the (normalized) mode. Auto and
// approval mode share the boundary (Risky and above); they differ in WHO reviews (the ladder).
func (c Classification) NeedsApproval(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case ModeUnrestricted:
		return false
	case "ask":
		return c.Safety > SafeAutoApprove
	default:
		return c.Safety >= Risky
	}
}

// Permission modes as the composer sends them.
const (
	ModeApproval     = "acceptEdits"
	ModeAuto         = "auto"
	ModeUnrestricted = "unrestricted"
)

// NormalizeMode canonicalizes a mode id: "auto" | "unrestricted" | "acceptEdits" (anything else).
func NormalizeMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "auto":
		return ModeAuto
	case "unrestricted", "turbo", "yolo", "danger", "bypass", "full-auto", "bypasspermissions", "bypass-permissions":
		return ModeUnrestricted
	default:
		return ModeApproval
	}
}

// ClassifyCommand is the command-text core (legacy classifyBareCommand): every command-bearing tool goes through
// it, so the same command is judged the same whatever tool carries it.
func ClassifyCommand(command string, policy Policy) Classification {
	command = strings.TrimSpace(command)
	if command == "" {
		return Classification{Safety: SafeAutoApprove, Reason: "空命令"}
	}
	// 1) Always-dangerous patterns. With the hard refuse off the command drops to Risky (never silently allowed).
	if reason, dangerous := matchDangerousCommand(command); dangerous {
		if policy.DisableMechanicalHardRefuse {
			return Classification{Safety: Risky, Reason: reason, RiskFactors: []string{"system_destructive"}}
		}
		return Classification{Safety: Dangerous, Reason: reason, RiskFactors: []string{"system_destructive"}}
	}
	// 2) Risk factors (user-disabled ones dropped).
	factors := policy.filterFactors(detectRiskFactors(command))
	// 3) Read-only allowlist with no factors.
	if len(factors) == 0 && !policy.DisableReadOnlyAllowlist && isReadOnlyCommand(command) {
		return Classification{Safety: SafeAutoApprove, Reason: "只读命令"}
	}
	// 4) Factors ⇒ risky.
	if len(factors) > 0 {
		return Classification{Safety: Risky, Reason: "命令含风险因素", RiskFactors: factors, FactorDriven: true}
	}
	// 5) Commands that may write files or run scripts.
	if commandMayWrite(command) || commandRunsScript(command) {
		return Classification{Safety: Normal, Reason: "可能修改文件"}
	}
	return Classification{Safety: Normal, Reason: "一般命令"}
}

// Harness risk levels (security.RiskLevel strings).
const (
	RiskWorkspaceWrite  = "workspace_write"
	RiskSystemExec      = "system_exec"
	RiskExternalNetwork = "external_network"
	RiskDestructive     = "destructive"
)

// CommandText returns the command a tool call would run (and true), or false for a tool without one. v3's
// command-bearing harness tools: vantaloom_exec (command), vantaloom_process_input (input typed into a running
// process — legacy vantaloom_process input), vantaloom_terminal_open (its optional first command),
// vantaloom_terminal_write (input typed into a shell), and the same two for another machine, vantaloom_remote_exec and
// vantaloom_remote_process_input.
func CommandText(toolName, arguments string) (string, bool) {
	var p struct {
		Command string `json:"command"`
		Cmd     string `json:"cmd"`
		Input   string `json:"input"`
	}
	if json.Unmarshal([]byte(strings.TrimSpace(arguments)), &p) != nil {
		return "", false
	}
	switch toolName {
	case "vantaloom_exec", "vantaloom_shell", "vantaloom_remote_exec":
		c := strings.TrimSpace(p.Command)
		if c == "" {
			c = strings.TrimSpace(p.Cmd)
		}
		return c, c != ""
	case "vantaloom_terminal_open":
		c := strings.TrimSpace(p.Command)
		return c, c != ""
	case "vantaloom_process_input", "vantaloom_remote_process_input", "vantaloom_terminal_write":
		c := strings.TrimSpace(p.Input)
		return c, c != ""
	}
	return "", false
}

// commandToolNames are the tools that always carry a command (arguments that do not parse are a parse error).
var commandToolNames = map[string]bool{"vantaloom_exec": true, "vantaloom_shell": true, "vantaloom_remote_exec": true}

// ClassifyToolCall classifies one harness tool call. Command-bearing calls are classified by their command (legacy
// classifyBareCommand). The rest go by the risk level their tool declares (a declared level is a floor; the host
// never lowers it): a file edit is "normal" (runs in both modes, as in legacy); a system or network operation without
// a command carries the matching incidental factor (process_management / network_access) — approval mode still asks
// for it as v3 always did, auto mode lets it through as legacy autoLow; a destructive tool is risky by declaration.
func ClassifyToolCall(toolName, arguments, riskLevel string, policy Policy) Classification {
	if command, ok := CommandText(toolName, arguments); ok {
		c := ClassifyCommand(command, policy)
		switch toolName {
		case "vantaloom_process_input":
			c.Reason = "托管进程：" + c.Reason
		case "vantaloom_remote_exec":
			c.Reason = "远端：" + c.Reason
		case "vantaloom_remote_process_input":
			c.Reason = "远端托管进程：" + c.Reason
		case "vantaloom_terminal_open", "vantaloom_terminal_write":
			c.Reason = "终端：" + c.Reason
		}
		return c
	}
	if commandToolNames[toolName] {
		return Classification{Safety: Risky, Reason: "参数解析失败", RiskFactors: []string{"parse_error"}}
	}
	if toolName == "vantaloom_install_mcp_server" {
		return Classification{Safety: Risky, Reason: "安装 MCP 服务（会下载并运行它的代码）"}
	}
	switch riskLevel {
	case RiskWorkspaceWrite:
		return Classification{Safety: Normal, Reason: "文件编辑"}
	case RiskDestructive:
		return Classification{Safety: Risky, Reason: "工具声明的风险级：破坏性操作"}
	case RiskSystemExec:
		return declaredFactor("工具声明的风险级：系统操作", "process_management", policy)
	case RiskExternalNetwork:
		return declaredFactor("工具声明的风险级：访问网络", "network_access", policy)
	default:
		return Classification{Safety: Normal, Reason: "未知工具"}
	}
}

// declaredFactor: a declared system / network operation is risky through its factor, so switching the factor off
// in 机械风险因素 relaxes it like the same factor on a command.
func declaredFactor(reason, factor string, policy Policy) Classification {
	if !policy.factorEnabled(factor) {
		return Classification{Safety: Normal, Reason: reason}
	}
	return Classification{Safety: Risky, Reason: reason, RiskFactors: []string{factor}, FactorDriven: true}
}

// PolicyFor builds the classifier policy from the switched-off factor list (unknown ids are ignored).
func PolicyFor(disabledFactors []string, disableReadOnly, disableHardRefuse bool) Policy {
	p := Policy{DisableReadOnlyAllowlist: disableReadOnly, DisableMechanicalHardRefuse: disableHardRefuse}
	for _, f := range disabledFactors {
		if IsTunableRiskFactor(f) {
			if p.DisabledFactors == nil {
				p.DisabledFactors = map[string]bool{}
			}
			p.DisabledFactors[f] = true
		}
	}
	return p
}

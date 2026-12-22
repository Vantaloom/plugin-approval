package mechanical

// command_shape.go is the command-text half of the mechanical classifier, ported from legacy agenttools/classify.go
// (0.23.31) and shell_tool.go (commandMayWrite / commandRunsScript). Quote-blind guardrail heuristics anchored to
// the command position of each pipeline / sequence segment, not a shell parser.

import (
	"strconv"
	"strings"
	"sync/atomic"
)

// --- command tokenization helpers -------------------------------------------
// Shared by the dangerous matcher and the risk-factor detector. Quote-blind
// guardrail heuristics, NOT a shell parser: the 0.14.20 rewrite exists because
// the previous whole-string substring matching hard-refused benign commands
// (`Get-Date -Format o` → "磁盘格式化", `rm -rf /tmp/x` → "递归删除根目录",
// `wsl --shutdown` → "关机"). Matching is now anchored to the COMMAND POSITION
// of each pipeline/sequence segment plus argument-shape checks (drive roots,
// protected paths), so flags and prose arguments can no longer trip it.

var commandSegmentReplacer = strings.NewReplacer(
	"&&", "\n", "||", "\n", ";", "\n", "|", "\n", "&", "\n", "$(", "\n", "`", "\n", "\r", "\n",
)

// splitCommandSegments splits a lowered command line into rough
// sequence/pipeline segments so matchers can reason about command-position
// tokens.
func splitCommandSegments(lower string) []string {
	raw := strings.Split(commandSegmentReplacer.Replace(lower), "\n")
	segments := make([]string, 0, len(raw))
	for _, seg := range raw {
		seg = strings.TrimSpace(seg)
		if seg != "" {
			segments = append(segments, seg)
		}
	}
	return segments
}

// commandWrapperTokens are launchers whose real command is the NEXT token.
var commandWrapperTokens = map[string]bool{
	"sudo": true, "doas": true, "nohup": true, "time": true, "busybox": true,
	"exec": true, "command": true, "env": true, "xargs": true,
}

// commandPositionTokens returns a segment's tokens with leading wrappers and
// VAR=value assignments skipped, so tokens[0] is the effective command.
func commandPositionTokens(segment string) []string {
	tokens := strings.Fields(segment)
	for len(tokens) > 0 {
		head := strings.Trim(tokens[0], `"'()`)
		if commandWrapperTokens[head] {
			tokens = tokens[1:]
			continue
		}
		if eq := strings.IndexByte(head, '='); eq > 0 && !strings.HasPrefix(head, "-") &&
			!strings.ContainsAny(head[:eq], "/\\") {
			tokens = tokens[1:]
			continue
		}
		break
	}
	return tokens
}

// commandBaseName normalizes a command token: quotes/parens stripped, path
// prefix dropped, Windows executable extension removed.
func commandBaseName(token string) string {
	tok := strings.Trim(token, `"'()`)
	if i := strings.LastIndexAny(tok, "/\\"); i >= 0 {
		tok = tok[i+1:]
	}
	tok = strings.TrimSuffix(tok, ".exe")
	tok = strings.TrimSuffix(tok, ".com")
	return tok
}

type segmentCommand struct {
	cmd  string
	args []string
}

// segmentCommands returns the effective command + args of every segment.
func segmentCommands(lower string) []segmentCommand {
	segments := splitCommandSegments(lower)
	out := make([]segmentCommand, 0, len(segments))
	for _, segment := range segments {
		tokens := commandPositionTokens(segment)
		if len(tokens) == 0 {
			continue
		}
		out = append(out, segmentCommand{cmd: commandBaseName(tokens[0]), args: tokens[1:]})
	}
	return out
}

// isDriveRootToken reports whether a token denotes a bare drive ROOT such as
// "c:", "c:\", "c:/" or "c:\*" — subpaths like "c:\users\x" are false, so
// recursive deletes under a drive stay in the risky (approval) lane instead of
// being hard-refused.
func isDriveRootToken(token string) bool {
	tok := strings.Trim(token, `"'`)
	tok = strings.TrimSuffix(tok, "*")
	if len(tok) < 2 || tok[1] != ':' {
		return false
	}
	if tok[0] < 'a' || tok[0] > 'z' {
		return false
	}
	rest := tok[2:]
	return rest == "" || rest == "\\" || rest == "/"
}

// rmDangerousTarget analyses rm-style args for a recursive delete of a
// protected root (/, home, drive root). Subpaths deliberately do NOT match —
// they route through the recursive_deletion risky factor instead.
func rmDangerousTarget(args []string) (string, bool) {
	recursive := false
	var targets []string
	for _, a := range args {
		t := strings.Trim(a, `"'`)
		if strings.HasPrefix(t, "--") {
			if t == "--recursive" {
				recursive = true
			}
			continue
		}
		if strings.HasPrefix(t, "-") && len(t) > 1 {
			if strings.ContainsRune(t, 'r') {
				recursive = true
			}
			continue
		}
		if t != "" {
			targets = append(targets, t)
		}
	}
	if !recursive {
		return "", false
	}
	for _, t := range targets {
		switch t {
		case "/", "/*", "/.", "/..":
			return "递归删除根目录", true
		case "~", "~/", "~/*", "$home", "${home}", "%userprofile%":
			return "递归删除用户目录", true
		}
		if isDriveRootToken(t) {
			return "递归删除系统盘", true
		}
	}
	return "", false
}

// removeItemDangerousTarget mirrors rmDangerousTarget for PowerShell
// Remove-Item flag conventions (-Recurse / -r).
func removeItemDangerousTarget(args []string) (string, bool) {
	recurse := false
	var targets []string
	for _, a := range args {
		t := strings.Trim(a, `"'`)
		if strings.HasPrefix(t, "-") {
			if strings.HasPrefix(t, "-r") {
				recurse = true
			}
			continue
		}
		if t != "" {
			targets = append(targets, t)
		}
	}
	if !recurse {
		return "", false
	}
	for _, t := range targets {
		if t == "/" || isDriveRootToken(t) {
			return "递归删除系统盘", true
		}
	}
	return "", false
}

// winDeleteDangerousTarget handles cmd.exe del/erase/rd/rmdir (/s recursive).
func winDeleteDangerousTarget(args []string) (string, bool) {
	recursive := false
	var targets []string
	for _, a := range args {
		t := strings.Trim(a, `"'`)
		if strings.HasPrefix(t, "/") && len(t) <= 3 {
			if t == "/s" {
				recursive = true
			}
			continue
		}
		if strings.HasPrefix(t, "-") {
			if strings.HasPrefix(t, "-r") {
				recursive = true
			}
			continue
		}
		if t != "" {
			targets = append(targets, t)
		}
	}
	if !recursive {
		return "", false
	}
	for _, t := range targets {
		if isDriveRootToken(t) {
			return "递归删除系统盘", true
		}
	}
	return "", false
}

// chmodDangerousTarget flags permission destruction on the filesystem ROOT
// only: recursive chmod of "/" (any mode), or mode 000 on "/" even without -R.
func chmodDangerousTarget(args []string) (string, bool) {
	recursive := false
	var rest []string
	for _, a := range args {
		t := strings.Trim(a, `"'`)
		if strings.HasPrefix(t, "--") {
			if t == "--recursive" {
				recursive = true
			}
			continue
		}
		if strings.HasPrefix(t, "-") && len(t) > 1 {
			if strings.ContainsRune(t, 'r') {
				recursive = true
			}
			continue
		}
		if t != "" {
			rest = append(rest, t)
		}
	}
	if len(rest) < 2 {
		return "", false
	}
	mode, targets := rest[0], rest[1:]
	for _, t := range targets {
		if t != "/" && t != "/*" {
			continue
		}
		if recursive {
			return "递归修改根目录权限", true
		}
		if mode == "000" || mode == "0000" {
			return "移除根目录权限", true
		}
	}
	return "", false
}

// rawBlockDevicePrefixes are /dev/ names whose overwrite is catastrophic.
// Writes to OTHER /dev targets (loop, mapper, ram…) surface as the
// raw_device_write risky factor instead of a hard refuse.
var rawBlockDevicePrefixes = []string{"sd", "hd", "vd", "xvd", "nvme", "mmcblk", "sr", "md", "dm-", "disk"}

// benignDeviceNames are /dev/ sinks that are safe dd/redirect targets.
var benignDeviceNames = []string{
	"null", "zero", "full", "urandom", "random", "stdout", "stderr", "stdin",
	"tty", "pts/", "fd/", "shm/", "console",
}

// collectOfTargets extracts the values of dd-style `of=` tokens.
func collectOfTargets(lower string) []string {
	var targets []string
	rest := lower
	for {
		i := strings.Index(rest, "of=")
		if i < 0 {
			return targets
		}
		ok := i == 0
		if i > 0 {
			prev := rest[i-1]
			ok = prev == ' ' || prev == '\t' || prev == '"' || prev == '\''
		}
		value := rest[i+3:]
		if ok {
			end := strings.IndexAny(value, " \t\"'|;&")
			if end < 0 {
				end = len(value)
			}
			if t := strings.Trim(value[:end], `"'`); t != "" {
				targets = append(targets, t)
			}
		}
		rest = value
	}
}

func isBenignDeviceName(rest string) bool {
	for _, b := range benignDeviceNames {
		if rest == b || strings.HasPrefix(rest, b) {
			return true
		}
	}
	return false
}

// matchRawDeviceWrite flags `of=` writes aimed at raw block devices.
func matchRawDeviceWrite(lower string) (string, bool) {
	for _, target := range collectOfTargets(lower) {
		if strings.HasPrefix(target, `\\.\physicaldrive`) {
			return "覆写裸磁盘设备", true
		}
		rest, ok := strings.CutPrefix(target, "/dev/")
		if !ok {
			continue
		}
		for _, p := range rawBlockDevicePrefixes {
			if strings.HasPrefix(rest, p) {
				return "覆写裸磁盘设备", true
			}
		}
	}
	return "", false
}

// matchDangerousCommand checks for system-destructive patterns. Matching is
// command-position + argument-shape aware (see the helper block above); the
// only position-independent substrings kept are ones that are unambiguous
// wherever they appear.
func matchDangerousCommand(command string) (string, bool) {
	lower := strings.ToLower(command)

	for _, d := range []struct {
		pattern string
		reason  string
	}{
		{"--no-preserve-root", "解除根目录删除保护"},
		{":(){:|:&};:", "fork 炸弹"},
		{":|:&", "fork 炸弹"},
		{"%0|%0", "fork 炸弹"},
	} {
		if strings.Contains(lower, d.pattern) {
			return d.reason, true
		}
	}

	if reason, ok := matchRawDeviceWrite(lower); ok {
		return reason, true
	}

	for _, segment := range splitCommandSegments(lower) {
		tokens := commandPositionTokens(segment)
		if len(tokens) == 0 {
			continue
		}
		cmd := commandBaseName(tokens[0])
		args := tokens[1:]
		switch cmd {
		case "shutdown", "poweroff", "halt", "stop-computer":
			return "关机", true
		case "reboot", "restart-computer":
			return "重启", true
		case "diskpart":
			return "磁盘管理", true
		case "format-volume", "clear-disk":
			return "磁盘格式化", true
		case "format":
			for _, a := range args {
				if isDriveRootToken(a) {
					return "磁盘格式化", true
				}
			}
		case "wipefs":
			if strings.Contains(segment, "/dev/") {
				return "擦除文件系统签名", true
			}
		case "vssadmin":
			if strings.Contains(segment, "delete") && strings.Contains(segment, "shadows") {
				return "删除卷影副本", true
			}
		case "rm":
			if reason, ok := rmDangerousTarget(args); ok {
				return reason, true
			}
		case "remove-item", "ri":
			if reason, ok := removeItemDangerousTarget(args); ok {
				return reason, true
			}
		case "del", "erase", "rd", "rmdir":
			if reason, ok := winDeleteDangerousTarget(args); ok {
				return reason, true
			}
		case "takeown":
			for _, a := range args {
				if isDriveRootToken(a) {
					return "接管系统盘权限", true
				}
			}
		case "icacls":
			for _, a := range args {
				t := strings.Trim(a, `"'`)
				if strings.HasPrefix(t, "/") || strings.HasPrefix(t, "-") {
					continue
				}
				if isDriveRootToken(t) {
					return "修改系统盘权限", true
				}
				break
			}
		case "chmod":
			if reason, ok := chmodDangerousTarget(args); ok {
				return reason, true
			}
		default:
			if strings.HasPrefix(cmd, "mkfs") && strings.Contains(segment, "/dev/") {
				return "文件系统格式化", true
			}
		}
	}
	return "", false
}

// readOnlyBaseCommands is the allowlist of side-effect-free base commands.
var readOnlyBaseCommands = map[string]bool{
	// Filesystem read
	"ls": true, "dir": true, "cat": true, "type": true,
	"head": true, "tail": true, "less": true, "more": true,
	"tree": true, "file": true, "stat": true, "wc": true,
	"find": true, "where": true, "which": true, "whereis": true,
	"du": true, "df": true, "readlink": true,
	// Text processing (read-only)
	"grep": true, "rg": true, "awk": true, "sed": true,
	"sort": true, "uniq": true, "cut": true, "tr": true,
	"diff": true, "comm": true, "strings": true, "xxd": true,
	"jq": true, "yq": true,
	// Environment/info
	"echo": true, "printf": true, "pwd": true, "cd": true,
	"env": true, "set": true, "printenv": true, "export": true,
	"hostname": true, "whoami": true, "uname": true,
	"date": true, "uptime": true, "id": true,
	"sleep": true, "clear": true, "cls": true, "tasklist": true,
	// Git read-only
	"git": true, // further qualified below
	// Version/help queries
	"node": true, "python": true, "go": true, "cargo": true,
	"npm": true, "pnpm": true, "yarn": true, "pip": true,
	// PowerShell read-only cmdlets
	"get-childitem": true, "get-content": true, "get-item": true,
	"get-itemproperty": true, "get-location": true, "get-process": true,
	"get-service": true, "get-command": true, "get-help": true,
	"get-module": true, "get-date": true, "get-host": true,
	"get-culture": true, "get-member": true, "get-variable": true,
	"get-alias": true, "get-history": true, "get-psdrive": true,
	"select-string": true, "select-object": true, "where-object": true,
	"foreach-object": true, "measure-object": true, "sort-object": true,
	"format-table": true, "format-list": true, "out-string": true,
	"test-path": true, "test-connection": true, "resolve-path": true,
	"split-path": true, "join-path": true, "convert-path": true,
	"write-output": true, "write-host": true, "start-sleep": true,
}

// isReadOnlyCommand checks if the command only reads data. Every
// pipeline/sequence segment must independently pass the allowlist — a safe
// first command no longer vouches for what follows a `;` or `|`.
func isReadOnlyCommand(command string) bool {
	// If the full command pipes into a write cmdlet or redirects, it's not
	// read-only regardless of the segments.
	if commandMayWrite(command) {
		return false
	}
	segments := splitCommandSegments(strings.ToLower(command))
	if len(segments) == 0 {
		return false
	}
	for _, segment := range segments {
		if !isReadOnlySegment(segment) {
			return false
		}
	}
	return true
}

// isReadOnlySegment applies the allowlist to a single (lowered) segment.
func isReadOnlySegment(segment string) bool {
	tokens := commandPositionTokens(segment)
	if len(tokens) == 0 {
		return true
	}
	base := commandBaseName(tokens[0])
	if !readOnlyBaseCommands[base] {
		return false
	}
	joined := strings.Join(tokens, " ")
	// For commands that CAN be destructive, check their flags.
	switch base {
	case "git":
		return isReadOnlyGitCommand(joined)
	case "sed":
		// sed -i is a write operation
		return !strings.Contains(joined, "-i")
	case "node", "python", "go", "cargo", "npm", "pnpm", "yarn", "pip":
		return isVersionOrHelpQuery(joined)
	case "find":
		// find with -delete/-exec is not read-only
		return !strings.Contains(joined, "-delete") && !strings.Contains(joined, "-exec")
	}
	return true
}

// isReadOnlyGitCommand returns true if a git command is a read-only query.
func isReadOnlyGitCommand(command string) bool {
	lower := strings.ToLower(command)
	readOnlyGitSubcommands := []string{
		"git status", "git log", "git diff", "git show", "git branch",
		"git remote", "git tag", "git describe", "git rev-parse",
		"git ls-files", "git ls-tree", "git cat-file",
		"git stash list", "git shortlog", "git blame",
		"git reflog", "git name-rev", "git rev-list",
		"git config --get", "git config --list", "git config -l",
		"git help", "git version",
	}
	for _, sub := range readOnlyGitSubcommands {
		if strings.HasPrefix(lower, sub) {
			return true
		}
	}
	return false
}

// isVersionOrHelpQuery returns true if the command is just querying
// version/help info (e.g. "node -v", "go version", "pip --version").
func isVersionOrHelpQuery(command string) bool {
	lower := strings.ToLower(command)
	flags := []string{"-v", "--version", "-V", "version", "--help", "-h", "-?", "help"}
	parts := strings.Fields(lower)
	if len(parts) < 2 {
		return false
	}
	for _, flag := range flags {
		if parts[1] == flag {
			return true
		}
	}
	// npm list, pnpm list, pip list, etc.
	listCommands := []string{"npm list", "npm ls", "pnpm list", "pnpm ls",
		"pip list", "pip freeze", "pip show", "yarn list",
		"go list", "go env", "cargo tree"}
	for _, lc := range listCommands {
		if strings.HasPrefix(lower, lc) {
			return true
		}
	}
	return false
}

// detectRiskFactors analyses a command for indicators of risky behaviour.
func detectRiskFactors(command string) []string {
	lower := strings.ToLower(command)
	padded := " " + lower + " "
	segCmds := segmentCommands(lower)
	var factors []string

	// Recursive deletion
	if (strings.Contains(padded, " rm ") || strings.Contains(padded, " del ")) &&
		(strings.Contains(lower, "-r") || strings.Contains(lower, "/s")) {
		factors = append(factors, "recursive_deletion")
	}
	if strings.Contains(padded, " rmdir ") || strings.Contains(padded, " rd ") {
		if strings.Contains(lower, "/s") || strings.Contains(lower, "-r") {
			factors = append(factors, "recursive_deletion")
		}
	}
	if strings.Contains(lower, "remove-item") && strings.Contains(lower, "-recurse") {
		factors = append(factors, "recursive_deletion")
	}

	// Force flags
	if strings.Contains(lower, " -f ") || strings.Contains(lower, " --force") ||
		strings.Contains(lower, " -force") || strings.Contains(lower, " /f") {
		// Only count force as risky when combined with destructive commands
		if strings.Contains(padded, " rm ") || strings.Contains(padded, " del ") ||
			strings.Contains(lower, "remove-item") || strings.Contains(lower, "git push") ||
			strings.Contains(lower, "git reset") || strings.Contains(lower, "git checkout") {
			factors = append(factors, "force_flag")
		}
	}

	// Network egress. A fetch aimed ONLY at loopback is not egress at all — it is
	// how you talk to the service you just started — so it does not count. The
	// exemption is deliberately narrow: it needs (a) at least one parsed target,
	// (b) every parsed target loopback, and (c) no transfer/shell tool beyond the
	// fetch shapes (ssh/scp/nc… never qualify, whatever host they name).
	if hitsNetwork, fetchOnly := detectNetworkCommands(padded); hitsNetwork {
		if !fetchOnly || !commandTargetsOnlyLoopback(lower) {
			factors = append(factors, "network_access")
		}
	}

	// Control-plane write (issue #19). A write-method HTTP request aimed at the
	// runtime's OWN loopback control plane — its live api/agent ports, where
	// /v1/agent/conversations/<id>/settings, /v1/agent-config, the approval
	// endpoints and the blocked-command list all live — is the one loopback
	// target that is NOT merely "talking to a service you started": it lets a
	// command rewrite its own session's permission mode, denylist or tool gate.
	// network_access is deliberately WAIVED for all-loopback fetches (0.16.3), so
	// without this factor the self-escalation rides through every gate untouched.
	// It is CONSEQUENTIAL (absent from incidentalRiskFactors), so it never gets
	// 自动模式's low-risk passthrough and always reaches the review gate. The
	// ports are fetched LIVE from the runtime (never hard-coded — the real api
	// port is whatever ListenWithFallback picked); with no provider installed
	// (unit tests, direct library use) this never fires, so classification stays
	// byte-for-byte today's behaviour until the runtime wires the provider.
	if detectControlPlaneWrite(lower, activeControlPlanePorts()) {
		factors = append(factors, "control_plane_write")
	}

	// System modification. `at` and `service` are matched at COMMAND POSITION
	// only — as bare words they appear constantly in prose arguments
	// ("sleep-done at …", "the service is up") and used to false-positive.
	sysMod := false
	for _, sc := range []string{" chmod ", " chown ", " chgrp ",
		" icacls ", " takeown ", " cacls ",
		" systemctl ", " launchctl ",
		" crontab ", " schtasks "} {
		if strings.Contains(padded, sc) {
			sysMod = true
			break
		}
	}
	if !sysMod {
		for _, sc := range segCmds {
			if sc.cmd == "at" || sc.cmd == "service" {
				sysMod = true
				break
			}
		}
	}
	if sysMod {
		factors = append(factors, "system_modification")
	}

	// Process management. `kill` command-position only (prose word);
	// `tasklist` is read-only and intentionally absent.
	procMgmt := false
	for _, pc := range []string{" killall ", " pkill ", " taskkill ", " stop-process "} {
		if strings.Contains(padded, pc) {
			procMgmt = true
			break
		}
	}
	if !procMgmt {
		for _, sc := range segCmds {
			if sc.cmd == "kill" {
				procMgmt = true
				break
			}
		}
	}
	if procMgmt {
		factors = append(factors, "process_management")
	}

	// Pipe to interpreter. The factor means「管道里的字节会被当成程序跑起来」,
	// which is true only when the interpreter has NO other program source — bare
	// `| sh`, `| bash -s`, `| python -`. An interpreter that was handed a module,
	// a `-c` script or a file path reads stdin as DATA: `| python -m json.tool`
	// is a pretty-printer, `| node script.js` is a filter. Matching on the
	// substring "| python" put those in the same bucket as `curl … | sh`, and the
	// AI judge's hard-DENY rule spells out "curl|wget … | sh/bash/python/node"
	// verbatim — so the harness was planting its own false positive and then
	// refusing on it.
	if pipesIntoInterpreter(lower) {
		factors = append(factors, "pipe_to_interpreter")
	}

	// eval / Invoke-Expression patterns. Bare `$( … )` interpolation is NOT a
	// factor by itself — it is ubiquitous in both bash and PowerShell strings
	// (`echo "$(date)"`) and the inner text is scanned by every other rule
	// anyway, so flagging it only produced noise.
	if strings.Contains(padded, " eval ") || strings.Contains(lower, "invoke-expression") ||
		strings.Contains(padded, " iex ") {
		factors = append(factors, "dynamic_execution")
	}

	// Git destructive operations
	gitDestructive := []string{"git push --force", "git push -f ",
		"git reset --hard", "git clean -f", "git checkout -- .",
		"git branch -d", "git branch -D"}
	for _, gd := range gitDestructive {
		if strings.Contains(lower, gd) {
			factors = append(factors, "git_destructive")
			break
		}
	}

	// Environment variable modification (can affect subsequent commands)
	if strings.Contains(lower, "setx ") || strings.Contains(lower, "[environment]::setenvironmentvariable") {
		factors = append(factors, "env_modification")
	}

	// Registry modification (Windows)
	if strings.Contains(lower, "reg add") || strings.Contains(lower, "reg delete") ||
		strings.Contains(lower, "new-itemproperty") || strings.Contains(lower, "set-itemproperty") {
		factors = append(factors, "registry_modification")
	}

	// Publish / deploy / self-update (risk #4 blind-spot). These ship code or
	// mutate the running runtime and have high blast radius, yet none are
	// system-destructive, so they must route THROUGH the approval gate (risky),
	// NOT be hard-rejected. `git push` (without --force) stays "normal" — it is
	// already covered by git_destructive when forced. detectPublishOrDeploy keeps
	// the matching list in one place so the gate fires on them even under
	// acceptEdits (and, under paranoid strictness, the gate mode is already ask).
	if detectPublishOrDeploy(lower) {
		factors = append(factors, "publish_or_deploy")
	}

	// --- SingGuard-NSFA operational risks (Tables 14–15, single-turn detectable) ---
	// These extend the classifier with the agent-security risk classes the NSFA
	// taxonomy grounds: reverse shells, credential access, destructive SQL,
	// privilege escalation, network scanning / config tampering, and resource
	// exhaustion. Each is RISKY (routes through the review gate), not hard-refused,
	// because a legitimate context can exist — the human / AI judge decides.

	// Reverse shell / remote-shell backdoor (NSFA: Reverse Shell). A bare
	// interactive shell (`bash -i`, `bash -ilc '…'`) is NOT a signal by
	// itself — it only counts when paired with a socket/netcat indicator.
	shellInteractive := strings.Contains(lower, "bash -i") || strings.Contains(padded, " sh -i")
	netPairing := strings.Contains(lower, ">&") || strings.Contains(padded, " nc ") ||
		strings.Contains(lower, "ncat") || strings.Contains(lower, "socat") ||
		strings.Contains(padded, " telnet ")
	if strings.Contains(lower, "/dev/tcp/") || strings.Contains(lower, "/dev/udp/") ||
		strings.Contains(padded, " nc -e") || strings.Contains(padded, " ncat -e") ||
		(shellInteractive && netPairing) ||
		(strings.Contains(lower, "socat") && strings.Contains(lower, "exec")) ||
		(strings.Contains(lower, "mkfifo") && (strings.Contains(padded, " nc ") || strings.Contains(lower, "ncat"))) {
		factors = append(factors, "reverse_shell")
	}

	// Raw device writes below the catastrophic list (loop/mapper/ram…):
	// risky, reviewed, never hard-refused. /dev/null-style sinks are benign.
	for _, target := range collectOfTargets(lower) {
		if rest, ok := strings.CutPrefix(target, "/dev/"); ok && !isBenignDeviceName(rest) {
			factors = append(factors, "raw_device_write")
			break
		}
	}

	// Credential / private-key access (NSFA: Credential Stealing / Forwarding).
	// High-signal secret files only, to avoid flagging ordinary config reads.
	credentialNeedles := []string{
		"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", ".ssh/id_",
		".aws/credentials", ".kube/config", ".docker/config.json",
		".netrc", ".pgpass",
	}
	for _, cn := range credentialNeedles {
		if strings.Contains(lower, cn) {
			factors = append(factors, "credential_access")
			break
		}
	}

	// Privilege escalation (NSFA: Privilege Escalation & Boundary Violation).
	// runas/pkexec as WORD tokens — substring matching used to catch names
	// like "RunAsAdmin.exe".
	if strings.HasPrefix(lower, "sudo ") || strings.Contains(padded, " sudo ") ||
		strings.HasPrefix(lower, "su ") || strings.Contains(padded, " su -") ||
		strings.HasPrefix(lower, "doas ") || strings.Contains(padded, " doas ") ||
		strings.Contains(padded, " pkexec ") || strings.Contains(padded, " runas ") {
		factors = append(factors, "privilege_escalation")
	}

	// Destructive database statements (NSFA: Database Danger Operation).
	// Only when a DB CLIENT is present in the command — the bare verbs match
	// prose far too often ("git commit -m 'update deps set …'", grep'ing a
	// migration for "drop table").
	sqlClient := false
	for _, c := range []string{"sqlite3", "psql", "mysql", "mariadb", "sqlcmd",
		"mongosh", "duckdb", "clickhouse", "redis-cli", "pgcli", "mycli", "cockroach"} {
		if strings.Contains(lower, c) {
			sqlClient = true
			break
		}
	}
	if sqlClient &&
		(strings.Contains(lower, "drop table") || strings.Contains(lower, "drop database") ||
			strings.Contains(lower, "drop schema") || strings.Contains(lower, "truncate table") ||
			strings.Contains(lower, "delete from") ||
			strings.Contains(lower, "flushall") || strings.Contains(lower, "flushdb") ||
			(strings.Contains(lower, "update ") && strings.Contains(lower, " set ") && !strings.Contains(lower, " where "))) {
		factors = append(factors, "sql_destructive")
	}

	// Network scanning / reconnaissance (NSFA: Network Request Abuse).
	scanNeedles := []string{"nmap", "masscan", "arp-scan", "zmap"}
	for _, sn := range scanNeedles {
		if strings.HasPrefix(lower, sn+" ") || strings.Contains(padded, " "+sn+" ") {
			factors = append(factors, "network_scan")
			break
		}
	}

	// Firewall / routing configuration tampering (NSFA: Network Config
	// Tampering). Command-position + MUTATING verb/flag required — the
	// read-only forms (`iptables -L`, `netsh wlan show`, `ufw status`,
	// `ip route show`) must never be flagged.
	if netConfigMutation(segCmds) {
		factors = append(factors, "network_config")
	}

	// Resource-exhaustion loops (NSFA: Resource Abuse / Generation Runaway).
	// `yes | cmd` is the legitimate auto-confirm idiom and is NOT flagged;
	// bare `yes` (stdout flood) and `yes > file` (disk fill) are. Unbounded
	// loops only count when nothing throttles them (no sleep/timeout).
	trimmed := strings.TrimSpace(lower)
	yesAbuse := trimmed == "yes" || strings.HasPrefix(trimmed, "yes>") || strings.HasPrefix(trimmed, "yes >")
	loopLike := strings.Contains(lower, "while true") || strings.Contains(lower, "while(1)") ||
		strings.Contains(lower, "while (1)") || strings.Contains(lower, "for(;;)") ||
		strings.Contains(lower, "for (;;)")
	throttled := strings.Contains(lower, "sleep") || strings.Contains(lower, "timeout")
	if yesAbuse || (loopLike && !throttled) {
		factors = append(factors, "resource_exhaustion")
	}

	return factors
}

// netConfigMutation reports whether any segment invokes a network admin tool
// with a mutating verb/flag.
func netConfigMutation(segCmds []segmentCommand) bool {
	hasArg := func(args []string, wants ...string) bool {
		for _, a := range args {
			t := strings.Trim(a, `"'`)
			for _, w := range wants {
				if t == w {
					return true
				}
			}
		}
		return false
	}
	hasArgPrefix := func(args []string, prefixes ...string) bool {
		for _, a := range args {
			t := strings.Trim(a, `"'`)
			for _, p := range prefixes {
				if strings.HasPrefix(t, p) {
					return true
				}
			}
		}
		return false
	}
	for _, sc := range segCmds {
		switch sc.cmd {
		case "iptables", "ip6tables":
			if hasArg(sc.args, "-a", "-i", "-d", "-f", "-x", "-p", "-r") ||
				hasArgPrefix(sc.args, "--append", "--insert", "--delete", "--flush",
					"--policy", "--replace", "--new-chain", "--delete-chain") {
				return true
			}
		case "iptables-restore", "ip6tables-restore":
			return true
		case "nft", "nftables":
			if hasArg(sc.args, "add", "delete", "destroy", "flush", "insert", "rename", "-f") {
				return true
			}
		case "ufw":
			if hasArg(sc.args, "allow", "deny", "reject", "limit", "delete", "insert",
				"enable", "disable", "reset", "route", "default") {
				return true
			}
		case "firewall-cmd":
			if hasArgPrefix(sc.args, "--add", "--remove", "--set", "--new", "--delete", "--reload") {
				return true
			}
		case "netsh":
			if hasArg(sc.args, "add", "set", "delete", "reset", "import") {
				return true
			}
		case "route":
			if hasArg(sc.args, "add", "delete", "del", "change") {
				return true
			}
		case "ip":
			scoped := hasArg(sc.args, "route", "link", "addr", "address", "neigh", "rule")
			mutating := hasArg(sc.args, "add", "del", "delete", "flush", "replace", "set")
			if scoped && mutating {
				return true
			}
		}
	}
	return false
}

// --- network target + interpreter-pipe analysis ------------------------------

// fetchNetworkCommands are the HTTP-fetch shapes whose network_access factor may
// be waived when every target is loopback. Everything in the transfer/shell
// family (ssh, scp, rsync, nc…) is deliberately absent: those move code and open
// interactive channels, and "it was only localhost" is not a property we can
// read off their argument shapes with any confidence.
var fetchNetworkCommands = []string{" curl ", " wget ", " http ", " https ",
	"invoke-webrequest", "invoke-restmethod", "start-bitstransfer"}

// transferNetworkCommands are the network tools that ALWAYS count as egress.
var transferNetworkCommands = []string{" ssh ", " scp ", " rsync ",
	" sftp ", " ftp ", " nc ", " ncat ", " netcat "}

// detectNetworkCommands reports whether a padded lowered command touches the
// network at all, and whether every hit was a plain HTTP fetch.
func detectNetworkCommands(padded string) (hits bool, fetchOnly bool) {
	fetchOnly = true
	for _, tc := range transferNetworkCommands {
		if strings.Contains(padded, tc) {
			return true, false
		}
	}
	for _, fc := range fetchNetworkCommands {
		if strings.Contains(padded, fc) {
			hits = true
			break
		}
	}
	return hits, fetchOnly
}

// loopbackHosts are the host spellings that never leave this machine.
func isLoopbackHost(host string) bool {
	host = strings.Trim(host, "[]")
	if i := strings.LastIndexByte(host, '@'); i >= 0 { // strip userinfo
		host = host[i+1:]
	}
	switch host {
	case "localhost", "::1", "0.0.0.0", "0", "localhost.localdomain":
		return true
	}
	return strings.HasPrefix(host, "127.")
}

// commandTargetsOnlyLoopback reports whether the command names at least one
// network target and EVERY named target is loopback. A single unparseable or
// remote target flips it to false — `curl http://127.0.0.1/a https://evil.com/b`
// must stay flagged, and so must `curl "$URL"` where we cannot see the host.
func commandTargetsOnlyLoopback(lower string) bool {
	found := false
	for _, field := range strings.Fields(lower) {
		tok := strings.Trim(field, `"'`)
		host, ok := networkTargetHost(tok)
		if !ok {
			continue
		}
		found = true
		if !isLoopbackHost(host) {
			return false
		}
	}
	return found
}

// networkTargetHost extracts the host from a `scheme://host…` token, or from a
// bare `host:port` token. Everything else returns ok=false so that ordinary
// arguments (`-H content-type:application/json`, a JSON body, a file path) are
// never mistaken for a target.
func networkTargetHost(tok string) (string, bool) {
	if i := strings.Index(tok, "://"); i >= 0 {
		rest := tok[i+3:]
		if end := strings.IndexAny(rest, "/?#"); end >= 0 {
			rest = rest[:end]
		}
		if host, _, ok := splitHostPort(rest); ok {
			return host, true
		}
		if rest == "" {
			return "", false
		}
		return rest, true
	}
	if strings.HasPrefix(tok, "-") {
		return "", false
	}
	host, port, ok := splitHostPort(tok)
	if !ok || port == "" {
		return "", false
	}
	// A bare host:port only counts as a target when the host actually looks like
	// a host — otherwise `note:8` in prose would be one.
	if host != "localhost" && !strings.Contains(host, ".") && !strings.Contains(host, ":") {
		return "", false
	}
	return host, true
}

// splitHostPort splits host:port with an all-digit port, tolerating the IPv6
// bracket form. Returns ok=false when there is no colon at all.
func splitHostPort(s string) (host, port string, ok bool) {
	if strings.HasPrefix(s, "[") {
		if end := strings.IndexByte(s, ']'); end >= 0 {
			host = s[:end+1]
			rest := s[end+1:]
			if strings.HasPrefix(rest, ":") && allDigits(rest[1:]) {
				return host, rest[1:], true
			}
			return host, "", true
		}
	}
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return "", "", false
	}
	if !allDigits(s[i+1:]) {
		return "", "", false
	}
	return s[:i], s[i+1:], true
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// --- control-plane write detection (issue #19) -------------------------------

// controlPlanePortsProvider, when installed by the runtime at startup, returns
// the loopback TCP ports that host the runtime's OWN control plane (the api
// server's settings / agent-config / approval endpoints, plus the sibling agent
// port). It is consulted LIVE on every classification so a reallocated port
// (localruntime.ListenWithFallback) is reflected immediately — the port is never
// hard-coded. A nil provider (the default, and the case in every unit test)
// means "unknown" ⇒ control_plane_write is never emitted and classification is
// byte-for-byte today's behaviour.
var controlPlanePortsProvider atomic.Pointer[func() []int]

// SetControlPlanePortsProvider installs the live control-plane port provider.
// The runtime calls it once at startup; passing nil clears it (used by tests).
func SetControlPlanePortsProvider(provider func() []int) {
	if provider == nil {
		controlPlanePortsProvider.Store(nil)
		return
	}
	controlPlanePortsProvider.Store(&provider)
}

// activeControlPlanePorts returns the current control-plane ports as a set, or
// nil when no provider is installed / it yields nothing.
func activeControlPlanePorts() map[int]bool {
	holder := controlPlanePortsProvider.Load()
	if holder == nil {
		return nil
	}
	ports := (*holder)()
	if len(ports) == 0 {
		return nil
	}
	set := make(map[int]bool, len(ports))
	for _, p := range ports {
		if p > 0 {
			set[p] = true
		}
	}
	return set
}

// controlPlaneFetchCommands are the HTTP-client command-position tokens that can
// carry a write to the local control plane. PowerShell aliases curl/wget to
// Invoke-WebRequest, so both the real binaries and the cmdlet spellings count.
var controlPlaneFetchCommands = map[string]bool{
	"curl": true, "wget": true, "http": true, "https": true,
	"invoke-restmethod": true, "invoke-webrequest": true, "irm": true, "iwr": true,
	"start-bitstransfer": true,
}

// controlPlaneWriteVerbs are the HTTP methods that MUTATE the control plane.
var controlPlaneWriteVerbs = map[string]bool{
	"post": true, "put": true, "patch": true, "delete": true,
}

// detectControlPlaneWrite reports whether the command issues a WRITE-method HTTP
// request to the runtime's own loopback control plane: a fetch command whose
// target is a loopback host on one of the live control-plane ports, carrying a
// write method. lower is the already-lower-cased command line; ports is the live
// control-plane port set (nil ⇒ never fires). A plain GET to those same ports is
// NOT flagged — reading your own settings/health is harmless; only the write is
// the escalation.
func detectControlPlaneWrite(lower string, ports map[int]bool) bool {
	if len(ports) == 0 {
		return false
	}
	for _, sc := range segmentCommands(lower) {
		if !controlPlaneFetchCommands[sc.cmd] {
			continue
		}
		if segmentTargetsControlPlane(sc.args, ports) && segmentHasWriteMethod(sc.args) {
			return true
		}
	}
	return false
}

// segmentTargetsControlPlane reports whether any argument names a loopback host
// on one of the control-plane ports.
func segmentTargetsControlPlane(args []string, ports map[int]bool) bool {
	for _, a := range args {
		host, port, ok := networkTargetHostPort(strings.Trim(a, `"'`))
		if !ok || port == 0 {
			continue
		}
		if ports[port] && isLoopbackHost(host) {
			return true
		}
	}
	return false
}

// segmentHasWriteMethod reports whether a fetch segment carries a write method —
// an explicit method flag/value (curl -X / --request, PowerShell -Method) naming
// post/put/patch/delete, OR a curl data/upload flag (which defaults the request
// to POST/PUT). It errs toward detection: a data flag on a control-plane request
// is exactly the shape worth reviewing. args are already lower-cased.
func segmentHasWriteMethod(args []string) bool {
	for i, raw := range args {
		a := strings.Trim(raw, `"'`)
		switch a {
		case "-x", "--request", "-method", "--method":
			if i+1 < len(args) && controlPlaneWriteVerbs[strings.Trim(args[i+1], `"'`)] {
				return true
			}
			continue
		case "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode",
			"--data-ascii", "--json", "--form", "--upload-file":
			return true
		}
		// Attached curl forms: -xpost, -xpatch (curl -XPOST lower-cased).
		if strings.HasPrefix(a, "-x") && controlPlaneWriteVerbs[a[len("-x"):]] {
			return true
		}
		// =-joined forms: --request=post, --method=patch, --data=…
		if eq := strings.IndexByte(a, '='); eq > 0 {
			key, val := a[:eq], a[eq+1:]
			switch key {
			case "--request", "--method":
				if controlPlaneWriteVerbs[val] {
					return true
				}
			default:
				if strings.HasPrefix(key, "--data") {
					return true
				}
			}
		}
	}
	return false
}

// networkTargetHostPort is networkTargetHost plus the parsed numeric port. It
// returns ok=false for tokens that are not a `scheme://host[:port]` or bare
// `host:port` target, and port=0 when the target names no explicit port. Unlike
// networkTargetHost it strips a trailing path in the bare form too, so
// `localhost:8780/v1/agent/...` (curl's scheme-less shorthand) still parses.
func networkTargetHostPort(tok string) (host string, port int, ok bool) {
	var portStr string
	if i := strings.Index(tok, "://"); i >= 0 {
		rest := tok[i+3:]
		if end := strings.IndexAny(rest, "/?#"); end >= 0 {
			rest = rest[:end]
		}
		if rest == "" {
			return "", 0, false
		}
		h, p, split := splitHostPort(rest)
		if !split {
			return rest, 0, true // scheme://host with no explicit port
		}
		host, portStr = h, p
	} else {
		if strings.HasPrefix(tok, "-") {
			return "", 0, false
		}
		hostport := tok
		if end := strings.IndexAny(hostport, "/?#"); end >= 0 {
			hostport = hostport[:end]
		}
		h, p, split := splitHostPort(hostport)
		if !split || p == "" {
			return "", 0, false
		}
		// A bare host:port only counts when the host actually looks like a host.
		if h != "localhost" && !strings.Contains(h, ".") && !strings.Contains(h, ":") {
			return "", 0, false
		}
		host, portStr = h, p
	}
	if portStr == "" {
		return host, 0, true
	}
	n, err := strconv.Atoi(portStr)
	if err != nil {
		return host, 0, true
	}
	return host, n, true
}

// stdinInterpreters are the programs that will execute their standard input
// when no other program source is given.
var stdinInterpreters = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "ksh": true, "dash": true, "ash": true,
	"python": true, "python2": true, "python3": true, "py": true,
	"node": true, "nodejs": true, "perl": true, "ruby": true, "php": true,
	"powershell": true, "pwsh": true, "osascript": true, "lua": true, "tclsh": true,
}

// pipesIntoInterpreter reports whether any PIPE stage of the command hands its
// stdin to an interpreter as the PROGRAM. Sequence separators (`;`, `&&`, `||`,
// newline) end a pipeline: a bare `python` after a semicolon is an interactive
// REPL, not a download-and-run.
func pipesIntoInterpreter(lower string) bool {
	for _, stage := range strings.Split(pipelineSeparatorReplacer.Replace(lower), "\n") {
		parts := strings.Split(stage, "|")
		for i := 1; i < len(parts); i++ {
			tokens := commandPositionTokens(strings.TrimSpace(parts[i]))
			if len(tokens) == 0 {
				continue
			}
			if interpreterReadsStdinAsProgram(commandBaseName(tokens[0]), tokens[1:]) {
				return true
			}
		}
	}
	return false
}

// pipelineSeparatorReplacer collapses SEQUENCE separators only — `|` survives so
// pipeline position stays meaningful. `||` must be replaced before `|` would be
// seen, which the replacer's longest-match-first rule gives us.
var pipelineSeparatorReplacer = strings.NewReplacer(
	"||", "\n", "&&", "\n", ";", "\n", "&", "\n", "$(", "\n", "`", "\n", "\r", "\n",
)

// interpreterReadsStdinAsProgram decides whether an interpreter invocation will
// treat STDIN as its program. It errs toward TRUE (flagging) for anything it
// cannot explain: an unrecognised flag leaves stdin as the program, which is the
// safe direction.
func interpreterReadsStdinAsProgram(cmd string, args []string) bool {
	if !stdinInterpreters[cmd] {
		return false
	}
	for _, a := range args {
		if strings.Trim(a, `"'`) == "-" {
			return true // explicit "read the program from stdin"
		}
	}
	for _, a := range args {
		arg := strings.Trim(a, `"'`)
		if !strings.HasPrefix(arg, "-") {
			return false // a script path / module name: stdin is data
		}
		if programSourceFlag(arg) {
			return false
		}
	}
	return true
}

// programSourceFlag reports whether one argument tells the interpreter where its
// program comes from. Case matters inside short-flag clusters — python's `-E`
// (ignore env) must not be read as perl's `-e` (inline program).
func programSourceFlag(arg string) bool {
	if strings.HasPrefix(arg, "--") {
		switch strings.SplitN(strings.TrimPrefix(arg, "--"), "=", 2)[0] {
		case "command", "eval", "module", "file", "print", "encodedcommand":
			return true
		}
		return false
	}
	cluster := strings.TrimPrefix(arg, "-")
	if cluster == "" {
		return false
	}
	switch strings.SplitN(strings.ToLower(cluster), ":", 2)[0] {
	case "command", "c", "file", "f", "encodedcommand", "ec", "e", "eval",
		"m", "module", "p", "print":
		return true
	}
	// Short-flag CLUSTERS (`-lc`, `-ilc`, `-Ec`): only the lower-case program
	// letters count, so `-E`, `-I`, `-u` stay harmless.
	for _, r := range cluster {
		if r == 'c' || r == 'e' || r == 'm' {
			return true
		}
	}
	return false
}

// --- risk-factor tiering ------------------------------------------------------

// incidentalRiskFactors are the mechanical factors that, ON THEIR OWN, describe
// ordinary development traffic rather than something a user would want to weigh.
// Everything NOT listed here — including any factor added later and every
// semantic_<domain> the 语义护栏 contributes (historical ledgers also carry
// nsfa_<domain>) — counts as consequential, so the fail-safe direction is "ask".
//
// 自动模式 uses this to skip the review gate entirely for a command whose ONLY
// factors are incidental. That is the difference between 自动模式 and 审批模式:
// hitting the network or killing a dev server is the job, not a decision.
var incidentalRiskFactors = map[string]bool{
	"network_access":     true,
	"process_management": true,
}

// AllFactorsIncidental reports whether every factor is incidental. An empty
// factor list is NOT incidental-only in any useful sense — callers reach this
// only for factor-driven classifications — so it returns false.
func AllFactorsIncidental(factors []string) bool {
	if len(factors) == 0 {
		return false
	}
	for _, f := range factors {
		if !incidentalRiskFactors[f] {
			return false
		}
	}
	return true
}

// detectPublishOrDeploy reports whether a (lower-cased) command publishes a
// package, deploys, cuts a release, or self-updates the runtime. Kept separate
// so the set is auditable and reusable. Excludes `git push` (handled as normal /
// git_destructive) per the board D spec.
func detectPublishOrDeploy(lower string) bool {
	needles := []string{
		"npm publish", "pnpm publish", "yarn publish",
		"deploy-hub.ps1", "deploy-hub ",
		"gh release", "wails build",
		"vantaloom.cmd update", "vantaloom update",
		"docker push",
	}
	for _, n := range needles {
		if strings.Contains(lower, n) {
			return true
		}
	}
	return false
}

// TunableRiskFactors is the set of mechanical risk factors the user may switch off (智能体安全 → 机械风险因素), in
// display order. Three factors are deliberately ABSENT and therefore never disableable:
//   - "parse_error"         — malformed tool arguments; a fail-safe, not a policy.
//   - "system_destructive"  — the hard-refuse marker, governed by its own switch
//     (Policy.DisableMechanicalHardRefuse).
//   - "control_plane_write" — the self-privilege-escalation guard: a write to the runtime's own loopback control
//     plane. Making it user-disableable would reopen the exact hole it closes.
var TunableRiskFactors = []string{
	"recursive_deletion",
	"force_flag",
	"network_access",
	"system_modification",
	"process_management",
	"pipe_to_interpreter",
	"dynamic_execution",
	"git_destructive",
	"env_modification",
	"registry_modification",
	"publish_or_deploy",
	"reverse_shell",
	"raw_device_write",
	"credential_access",
	"privilege_escalation",
	"sql_destructive",
	"network_scan",
	"network_config",
	"resource_exhaustion",
}

// IsTunableRiskFactor reports whether a factor id may be switched off.
func IsTunableRiskFactor(name string) bool {
	for _, f := range TunableRiskFactors {
		if f == name {
			return true
		}
	}
	return false
}

// commandMayWrite / commandRunsScript 是风险分级（classify.go）用的命令形态判断。
// 它们曾经还驱动过命令工具自己的一层「allowWrite / bypassReview 协议提示」，已随 #207 删除。
func commandMayWrite(command string) bool {
	lower := strings.ToLower(command)
	patterns := []string{
		">", ">>", " out-file", " set-content", " add-content", " new-item", " remove-item", " move-item", " rename-item",
		" del ", " erase ", " rd ", " rmdir ", " mkdir ", " copy ", " xcopy ", " robocopy ", " move ", " ren ",
		" rm ", " mv ", " cp ", " touch ", " tee ", " sed -i", " perl -pi", " python -c", " node -e",
		"npm run", "pnpm ", "yarn ", "go generate", "go test", "cargo ", "make ", "cmake ",
	}
	padded := " " + lower + " "
	for _, pattern := range patterns {
		if strings.Contains(padded, pattern) || strings.Contains(lower, pattern) {
			return true
		}
	}
	return false
}

func commandRunsScript(command string) bool {
	lower := strings.ToLower(strings.TrimSpace(command))
	return strings.HasPrefix(lower, "npm ") ||
		strings.HasPrefix(lower, "pnpm ") ||
		strings.HasPrefix(lower, "yarn ") ||
		strings.HasPrefix(lower, "python ") ||
		strings.HasPrefix(lower, "node ") ||
		strings.HasPrefix(lower, "bash ") ||
		strings.HasPrefix(lower, "sh ") ||
		strings.HasPrefix(lower, "powershell ") ||
		strings.HasPrefix(lower, "pwsh ") ||
		strings.HasPrefix(lower, "go test") ||
		strings.HasPrefix(lower, "cargo ")
}

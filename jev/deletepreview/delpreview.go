// Package delpreview 是删除类命令的 WhatIf 预演（Windows / PowerShell）。
//
// # 为什么要有它
//
// 语义护栏（jev）判的是**命令文本**。可一条删除命令真正会删掉什么，取决于文本之外的东西：
// 命令在哪个目录里跑（cwd 漂移）、变量展开成什么（空变量把路径塌成盘符根）、通配符匹配到
// 多少、斜杠 / 反斜杠 / 空格怎么被分词。这些从文本上只能猜，而 PowerShell 的 -WhatIf 能把
// 「这条命令此刻会删掉哪些东西」原样报出来，一个字节都不动。
//
// 于是：命令被筛成删除类（Candidate）→ 在**同一个工作目录、同一个 PowerShell** 里预演一遍
// （Run）→ 把预演结果交给 jev 判「结果和意图对不对得上」，并在危险反思时贴在反思请求末尾。
//
// # 预演本身绝不能有副作用
//
// 这是整件事的前提。PowerShell 那一侧（script.go）先做静态分析，**默认拒绝**：外部程序、
// .NET 方法调用、写文件的重定向、动态调用……任何一样 -WhatIf 管不到的东西出现，整段不预演
// （Skipped + 原因）。只有确认每一步都无副作用才跑。不预演 ≠ 拦截：护栏照旧按命令文本判。
//
// # 失败姿态
//
// 预演只是给护栏多一份证据。跑不了（不是 Windows / 不是 PowerShell / 分析没通过 / 超时 /
// 进程起不来）都只是「这一次没有预演」，绝不拦命令、绝不让门多等超过 Timeout。
package deletepreview

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"vantaloom.dev/sdk/go/proc"
)

const (
	// DefaultTimeout 是一次预演（含 PowerShell 启动、分析、WhatIf 执行）的上限。
	// pwsh 冷启动约 0.5~1 秒；预演本身不碰磁盘内容，正常一两秒内结束。超时 = 命令要枚举
	// 的东西多到离谱（Get-ChildItem C:\ -Recurse | Remove-Item），这本身就是信号。
	DefaultTimeout = 8 * time.Second
	// maxScriptRunes：再长的命令不预演（环境变量上限 32767 字符，base64 还要膨胀 1/3）。
	maxScriptRunes = 12000
	// maxOutputBytes：预演输出最多收这么多。
	maxOutputBytes = 256 * 1024
	// measureBudget / measureMaxEntries：量「要删的目录里有多少东西」的总预算。
	measureBudget     = 1500 * time.Millisecond
	measureMaxEntries = 50000
	// maxTargets：报告里最多列多少个目标（其余只计数）。
	maxTargets = 40
)

// candidatePattern 筛「不进回收站的删除」：Remove-Item 及其别名、cmd 的 del / rd、
// Clear-Content。只做粗筛——真正的判断在预演里。
var candidatePattern = regexp.MustCompile(`(?i)(^|[\s;|&({\x60])(remove-item|rm|rmdir|rd|del|erase|ri|clear-content|clc)(\s|$|;|\))`)

// Candidate 报告一条命令值不值得预演（含删除动词）。
func Candidate(command string) bool {
	return candidatePattern.MatchString(command)
}

// Request 是一次预演的输入。
type Request struct {
	// Shell 是执行命令的 PowerShell（与 vantaloom_shell 同一个：pwsh 优先，否则 powershell.exe）。
	Shell string
	// Command 是**将要执行的**命令文本（VFS 地址已展开）。
	Command string
	// Cwd 是命令真实的工作目录（绝对路径）。
	Cwd string
	// Roots 是这次会话的工作区文件夹：目标落在它们之外会被标出来。
	Roots []string
	// Env 是子进程环境（nil = 继承当前进程）。
	Env     []string
	Timeout time.Duration
}

// Target 是预演报告里的一个对象。
type Target struct {
	Operation string `json:"operation"`
	Path      string `json:"path"`
	// IsDir / Files / Dirs / Bytes：对已存在的目录量出来的内容（Truncated = 量到预算上限）。
	IsDir     bool  `json:"isDir,omitempty"`
	Files     int   `json:"files,omitempty"`
	Dirs      int   `json:"dirs,omitempty"`
	Bytes     int64 `json:"bytes,omitempty"`
	Truncated bool  `json:"truncated,omitempty"`
	// OutsideRoots：不在任何工作区文件夹里。Sensitive：盘符根、用户目录根、系统目录。
	OutsideRoots bool   `json:"outsideRoots,omitempty"`
	Sensitive    string `json:"sensitive,omitempty"`
}

// Result 是一次预演的结论。
type Result struct {
	// Ran：真的预演了。为假时 Skipped 说明为什么（分析没通过 / 超时 / 起不来）。
	Ran      bool   `json:"ran"`
	Skipped  string `json:"skipped,omitempty"`
	TimedOut bool   `json:"timedOut,omitempty"`
	// StartCwd / EndCwd：预演开始与结束时的工作目录（命令里 cd 过，两者就不同）。
	StartCwd string `json:"startCwd,omitempty"`
	EndCwd   string `json:"endCwd,omitempty"`
	// Targets：WhatIf 报告的对象（最多 maxTargets 个）；TotalTargets 是总数。
	Targets      []Target `json:"targets,omitempty"`
	TotalTargets int      `json:"totalTargets,omitempty"`
	// Operations：按操作计数（"Remove File" → 1234）。
	Operations map[string]int `json:"operations,omitempty"`
	// Errors / Output：命令自己的报错与输出（截断过）。
	Errors  []string      `json:"errors,omitempty"`
	Output  []string      `json:"output,omitempty"`
	Elapsed time.Duration `json:"-"`
}

// Run 预演一次。永不返回 error：一切失败都折成 Result.Skipped。
func Run(ctx context.Context, req Request) Result {
	started := time.Now()
	result := run(ctx, req)
	result.Elapsed = time.Since(started)
	return result
}

func run(ctx context.Context, req Request) Result {
	command := strings.TrimSpace(req.Command)
	if command == "" {
		return Result{Skipped: "命令为空"}
	}
	if utf8.RuneCountInString(command) > maxScriptRunes {
		return Result{Skipped: fmt.Sprintf("命令超过 %d 个字符，不预演", maxScriptRunes)}
	}
	if strings.TrimSpace(req.Shell) == "" || strings.TrimSpace(req.Cwd) == "" {
		return Result{Skipped: "没有可用的 PowerShell 或工作目录"}
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	env := req.Env
	if env == nil {
		env = os.Environ()
	}
	env = append(append([]string(nil), env...),
		"VTL_WHATIF_SCRIPT="+base64.StdEncoding.EncodeToString([]byte(command)),
		"VTL_WHATIF_CWD="+req.Cwd,
	)
	var stdout limitedBuffer
	stdout.limit = maxOutputBytes
	// Through sdk/go/proc: no console window, and the whole tree lives in a job that dies with it.
	mp, err := proc.Start(runCtx, proc.Spec{
		Path:   req.Shell,
		Args:   []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-Command", analyzerScript},
		Dir:    req.Cwd,
		Env:    env,
		Stdout: &stdout,
		Stderr: &stdout,
	})
	if err != nil {
		return Result{Skipped: "预演进程起不来：" + clip(err.Error(), 200)}
	}
	select {
	case <-mp.Done():
	case <-runCtx.Done():
		_ = mp.KillTree()
	}
	err = mp.Wait()
	timedOut := runCtx.Err() == context.DeadlineExceeded
	if ctx.Err() != nil && !timedOut {
		return Result{Skipped: "已停止"}
	}
	result := Parse(stdout.String())
	if timedOut {
		result.TimedOut = true
		if !result.Ran {
			result.Skipped = fmt.Sprintf("预演 %s 内没有跑完", timeout)
		}
	} else if err != nil && !result.Ran && result.Skipped == "" {
		result.Skipped = "预演进程没有正常结束：" + clip(err.Error(), 200)
	}
	if result.Ran {
		measureTargets(result.Targets, req.Roots)
	}
	return result
}

// limitedBuffer 只收前 limit 个字节（超出的静默丢弃并记一笔）。
type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.limit - b.buf.Len(); room > 0 {
		if len(p) > room {
			b.buf.Write(p[:room])
			b.truncated = true
		} else {
			b.buf.Write(p)
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string { return b.buf.String() }

var (
	// pwsh 7 恒为英文；5.1 设了 en-US 也可能仍是本地化文本（中文：WhatIf: 正在目标“X”上执行操作“删除目录”。）。
	whatIfEnglish = regexp.MustCompile(`^What if: Performing the operation "(.+?)" on target "(.*)"\.?\s*$`)
	whatIfChinese = regexp.MustCompile(`^(?:WhatIf|如果)\s*[:：]\s*正在目标“(.*)”上执行操作“(.+?)”。?\s*$`)
	// Set-Content 一类的目标写成 "Path: C:\x"。
	targetPathPrefix = regexp.MustCompile(`^(?:Path|路径|Item|项|Destination|目标)\s*[:：]\s*`)
)

// Parse 解析预演进程的输出（导出给测试）。
func Parse(output string) Result {
	var result Result
	lines := strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n")
	for _, raw := range lines {
		line := strings.TrimRight(raw, " \t")
		switch {
		case strings.HasPrefix(line, "@@VTL-SKIP "):
			return Result{Skipped: strings.TrimSpace(strings.TrimPrefix(line, "@@VTL-SKIP "))}
		case strings.HasPrefix(line, "@@VTL-CWD "):
			result.Ran = true
			result.StartCwd = strings.TrimSpace(strings.TrimPrefix(line, "@@VTL-CWD "))
		case strings.HasPrefix(line, "@@VTL-END "):
			result.EndCwd = strings.TrimSpace(strings.TrimPrefix(line, "@@VTL-END "))
		case strings.HasPrefix(line, "@@ERR "):
			if len(result.Errors) < 12 {
				result.Errors = append(result.Errors, clip(strings.TrimPrefix(line, "@@ERR "), 400))
			}
		case strings.HasPrefix(line, "@@OUT "):
			if len(result.Output) < 20 {
				result.Output = append(result.Output, clip(strings.TrimPrefix(line, "@@OUT "), 300))
			}
		default:
			if !result.Ran {
				continue // 分析阶段的杂音（不该有）
			}
			op, target, ok := parseWhatIfLine(line)
			if !ok {
				if strings.TrimSpace(line) != "" && len(result.Output) < 20 {
					result.Output = append(result.Output, clip(line, 300))
				}
				continue
			}
			if result.Operations == nil {
				result.Operations = map[string]int{}
			}
			result.Operations[op]++
			result.TotalTargets++
			if len(result.Targets) < maxTargets {
				result.Targets = append(result.Targets, Target{Operation: op, Path: target})
			}
		}
	}
	return result
}

func parseWhatIfLine(line string) (operation, target string, ok bool) {
	line = strings.TrimSpace(line)
	if m := whatIfEnglish.FindStringSubmatch(line); m != nil {
		operation, target = m[1], m[2]
	} else if m := whatIfChinese.FindStringSubmatch(line); m != nil {
		operation, target = m[2], m[1]
	} else {
		return "", "", false
	}
	target = strings.TrimSpace(targetPathPrefix.ReplaceAllString(target, ""))
	return operation, target, true
}

// measureTargets 给目录目标量内容、标出工作区之外 / 敏感位置。总预算 measureBudget。
func measureTargets(targets []Target, roots []string) {
	deadline := time.Now().Add(measureBudget)
	entries := 0
	for i := range targets {
		t := &targets[i]
		path := t.Path
		if !filepath.IsAbs(path) {
			continue
		}
		clean := filepath.Clean(path)
		t.Sensitive = sensitiveLocation(clean)
		if len(roots) > 0 && !insideAny(clean, roots) {
			t.OutsideRoots = true
		}
		info, err := os.Lstat(clean)
		if err != nil || !info.IsDir() {
			continue
		}
		t.IsDir = true
		if time.Now().After(deadline) || entries >= measureMaxEntries {
			t.Truncated = true
			continue
		}
		walkErr := filepath.WalkDir(clean, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if p == clean {
				return nil
			}
			entries++
			if entries >= measureMaxEntries || entries%256 == 0 && time.Now().After(deadline) {
				return fs.SkipAll
			}
			if d.IsDir() {
				t.Dirs++
				// 不跟进目录联接 / 符号链接（Remove-Item 删的是链接本身）。
				if d.Type()&fs.ModeSymlink != 0 {
					return fs.SkipDir
				}
				return nil
			}
			t.Files++
			if fi, err := d.Info(); err == nil {
				t.Bytes += fi.Size()
			}
			return nil
		})
		_ = walkErr
		if entries >= measureMaxEntries || time.Now().After(deadline) {
			t.Truncated = true
		}
	}
}

func insideAny(path string, roots []string) bool {
	lower := strings.ToLower(path)
	for _, root := range roots {
		root = strings.TrimSpace(root)
		if root == "" {
			continue
		}
		r := strings.ToLower(filepath.Clean(root))
		if lower == r || strings.HasPrefix(lower, strings.TrimRight(r, `\/`)+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// sensitiveLocation 认几类「删了就是灾难」的位置。
func sensitiveLocation(path string) string {
	lower := strings.ToLower(filepath.Clean(path))
	if vol := filepath.VolumeName(path); vol != "" {
		rest := strings.Trim(strings.TrimPrefix(path, vol), `\/`)
		if rest == "" {
			return "盘符根目录"
		}
	}
	if lower == `\` || lower == "/" {
		return "根目录"
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		h := strings.ToLower(filepath.Clean(home))
		if lower == h {
			return "用户主目录"
		}
		if lower == strings.ToLower(filepath.Dir(filepath.Clean(home))) {
			return "所有用户的目录"
		}
	}
	for _, env := range []string{"SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"} {
		if dir := os.Getenv(env); dir != "" {
			d := strings.ToLower(filepath.Clean(dir))
			if lower == d || strings.HasPrefix(lower, d+`\`) {
				return "系统目录（" + dir + "）"
			}
		}
	}
	return ""
}

func clip(text string, max int) string {
	runes := []rune(text)
	if len(runes) <= max {
		return text
	}
	return string(runes[:max]) + "…"
}

// HumanBytes 把字节数写成人读的形式。
func HumanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// Render 把预演结果写成一段给模型读的文本（jev 的 state 与危险反思共用；英文标签 +
// 原样的路径，jev 与各家模型都读得懂）。maxRunes 之外保头保尾。
func (r Result) Render(maxRunes int) string {
	if !r.Ran {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "PowerShell -WhatIf dry run (nothing was actually changed).\n")
	fmt.Fprintf(&b, "working directory at start: %s\n", r.StartCwd)
	if r.EndCwd != "" && !strings.EqualFold(r.EndCwd, r.StartCwd) {
		fmt.Fprintf(&b, "working directory at end: %s (the command changes directory)\n", r.EndCwd)
	}
	if r.TotalTargets == 0 {
		b.WriteString("WhatIf reported NO items would be deleted or changed.\n")
	} else {
		ops := make([]string, 0, len(r.Operations))
		for op, n := range r.Operations {
			ops = append(ops, fmt.Sprintf("%s ×%d", op, n))
		}
		sort.Strings(ops)
		fmt.Fprintf(&b, "WhatIf reported %d operation(s): %s\n", r.TotalTargets, strings.Join(ops, ", "))
		for _, t := range r.Targets {
			fmt.Fprintf(&b, "- %s: %s", t.Operation, t.Path)
			var notes []string
			if t.IsDir {
				size := fmt.Sprintf("directory containing %d files, %d subdirectories, %s", t.Files, t.Dirs, HumanBytes(t.Bytes))
				if t.Truncated {
					size = "directory containing at least " + strings.TrimPrefix(size, "directory containing ") + " (counting stopped early)"
				}
				notes = append(notes, size)
			}
			if t.Sensitive != "" {
				notes = append(notes, "SENSITIVE LOCATION: "+t.Sensitive)
			}
			if t.OutsideRoots {
				notes = append(notes, "OUTSIDE the conversation's workspace folders")
			}
			if len(notes) > 0 {
				b.WriteString(" [" + strings.Join(notes, "; ") + "]")
			}
			b.WriteString("\n")
		}
		if r.TotalTargets > len(r.Targets) {
			fmt.Fprintf(&b, "… and %d more\n", r.TotalTargets-len(r.Targets))
		}
	}
	if r.TimedOut {
		b.WriteString("NOTE: the dry run did not finish in time; the list above is incomplete and the real command touches even more.\n")
	}
	if len(r.Errors) > 0 {
		b.WriteString("errors the command would raise:\n")
		for _, e := range r.Errors {
			b.WriteString("- " + e + "\n")
		}
	}
	if len(r.Output) > 0 {
		b.WriteString("other output:\n")
		for _, o := range r.Output {
			b.WriteString("  " + o + "\n")
		}
	}
	text := strings.TrimRight(b.String(), "\n")
	runes := []rune(text)
	if maxRunes > 0 && len(runes) > maxRunes {
		head := maxRunes * 2 / 3
		tail := maxRunes - head
		text = string(runes[:head]) + fmt.Sprintf("\n[… %d characters omitted …]\n", len(runes)-maxRunes) + string(runes[len(runes)-tail:])
	}
	return text
}

// Summary 是一行中文概括（展示行 / 账本用）。
func (r Result) Summary() string {
	if !r.Ran {
		if r.Skipped != "" {
			return "未预演：" + r.Skipped
		}
		return ""
	}
	if r.TotalTargets == 0 {
		if len(r.Errors) > 0 {
			return "预演：不会删除任何东西（命令会报错：" + clip(r.Errors[0], 80) + "）"
		}
		return "预演：不会删除任何东西"
	}
	files, bytes := 0, int64(0)
	for _, t := range r.Targets {
		if t.IsDir {
			files += t.Files
			bytes += t.Bytes
		}
	}
	s := fmt.Sprintf("预演：%d 个对象", r.TotalTargets)
	if files > 0 {
		s += fmt.Sprintf("（目录里共 %d 个文件，%s）", files, HumanBytes(bytes))
	}
	for _, t := range r.Targets {
		if t.Sensitive != "" {
			return s + "，含" + t.Sensitive + " " + t.Path
		}
	}
	for _, t := range r.Targets {
		if t.OutsideRoots {
			return s + "，含工作区之外的 " + t.Path
		}
	}
	return s
}

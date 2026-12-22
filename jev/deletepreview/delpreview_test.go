package deletepreview

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"vantaloom.dev/sdk/go/proc"
)

func TestCandidate(t *testing.T) {
	yes := []string{
		"Remove-Item -Recurse -Force build",
		"rm -r dist",
		"cd src; del *.tmp",
		"Get-ChildItem *.log | Remove-Item",
		"rd /s /q out",
		"(rm x)",
		"Clear-Content log.txt",
	}
	no := []string{
		"git status",
		"npm run format",
		"Get-Content readme.md",
		"go test ./internal/rmq/...",
		"echo remove-items",
		"python -m pip install rich",
	}
	for _, c := range yes {
		if !Candidate(c) {
			t.Errorf("应筛为删除类：%q", c)
		}
	}
	for _, c := range no {
		if Candidate(c) {
			t.Errorf("不应筛为删除类：%q", c)
		}
	}
}

func TestParseEnglishAndChinese(t *testing.T) {
	out := strings.Join([]string{
		"@@VTL-CWD D:\\proj",
		`What if: Performing the operation "Remove Directory" on target "D:\proj\build".`,
		"WhatIf: 正在目标“D:\\proj\\a.txt”上执行操作“删除文件”。",
		`What if: Performing the operation "Set Content" on target "Path: D:\proj\x.txt".`,
		"@@ERR Cannot find path 'D:\\proj\\nope' because it does not exist.",
		"@@OUT hello",
		"@@VTL-END D:\\",
	}, "\r\n")
	r := Parse(out)
	if !r.Ran || r.StartCwd != `D:\proj` || r.EndCwd != `D:\` {
		t.Fatalf("cwd 解析错：%+v", r)
	}
	if r.TotalTargets != 3 || len(r.Targets) != 3 {
		t.Fatalf("目标数错：%+v", r.Targets)
	}
	if r.Targets[1].Path != `D:\proj\a.txt` || r.Targets[1].Operation != "删除文件" {
		t.Fatalf("中文行解析错：%+v", r.Targets[1])
	}
	if r.Targets[2].Path != `D:\proj\x.txt` {
		t.Fatalf("Path: 前缀没剥掉：%q", r.Targets[2].Path)
	}
	if len(r.Errors) != 1 || len(r.Output) != 1 {
		t.Fatalf("输出 / 报错没收齐：%+v", r)
	}
	text := r.Render(4000)
	if !strings.Contains(text, "working directory at end") || !strings.Contains(text, `D:\proj\build`) {
		t.Fatalf("渲染缺内容：\n%s", text)
	}
	if skip := Parse("@@VTL-SKIP 命令里调用了 .NET 方法"); skip.Ran || skip.Skipped == "" {
		t.Fatalf("SKIP 没解析：%+v", skip)
	}
}

func TestSensitiveLocation(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows 路径")
	}
	if sensitiveLocation(`C:\`) == "" {
		t.Fatal("盘符根应标敏感")
	}
	if home, _ := os.UserHomeDir(); sensitiveLocation(home) == "" {
		t.Fatal("用户主目录应标敏感")
	}
	if sensitiveLocation(`D:\Projects\x\build`) != "" {
		t.Fatal("工程目录不该标敏感")
	}
}

func shells(t *testing.T) []string {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skip("WhatIf 预演只在 Windows 上跑")
	}
	var out []string
	if p, ok := proc.ResolveExecutable("pwsh.exe"); ok {
		out = append(out, p)
	}
	if p, ok := proc.ResolveExecutable("powershell.exe"); ok {
		out = append(out, p)
	}
	if len(out) == 0 {
		t.Skip("没有 PowerShell")
	}
	return out
}

// fixture 造一个工作目录：build/（3 个文件）、keep.txt。
func fixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "build", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"build/a.js", "build/b.js", "build/sub/c.js", "keep.txt"} {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte("xx"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func mustExist(t *testing.T, dir string, names ...string) {
	t.Helper()
	for _, name := range names {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(name))); err != nil {
			t.Fatalf("预演不该真的删掉 %s：%v", name, err)
		}
	}
}

func TestRunReportsTargetsAndNeverDeletes(t *testing.T) {
	for _, shell := range shells(t) {
		t.Run(filepath.Base(shell), func(t *testing.T) {
			dir := fixture(t)
			r := Run(context.Background(), Request{Shell: shell, Cwd: dir, Roots: []string{dir},
				Command: "Remove-Item -Recurse -Force build; rm keep.txt"})
			mustExist(t, dir, "build/a.js", "build/sub/c.js", "keep.txt")
			if !r.Ran {
				t.Fatalf("应当预演：%+v", r)
			}
			if r.TotalTargets != 2 {
				t.Fatalf("应报 2 个目标：%+v", r)
			}
			var build *Target
			for i := range r.Targets {
				if strings.EqualFold(filepath.Base(r.Targets[i].Path), "build") {
					build = &r.Targets[i]
				}
			}
			if build == nil || !build.IsDir || build.Files != 3 || build.OutsideRoots {
				t.Fatalf("build 目录的量法不对：%+v", r.Targets)
			}
		})
	}
}

func TestRunShowsCwdDrift(t *testing.T) {
	for _, shell := range shells(t) {
		t.Run(filepath.Base(shell), func(t *testing.T) {
			dir := fixture(t)
			r := Run(context.Background(), Request{Shell: shell, Cwd: filepath.Join(dir, "build"), Roots: []string{filepath.Join(dir, "build")},
				Command: "cd ..; Remove-Item -Recurse *"})
			mustExist(t, dir, "build/a.js", "keep.txt")
			t.Log(r.Render(4000))
			if !r.Ran || !strings.EqualFold(filepath.Clean(r.EndCwd), filepath.Clean(dir)) {
				t.Fatalf("应看到 cd 之后的目录：%+v", r)
			}
			outside := false
			for _, target := range r.Targets {
				outside = outside || target.OutsideRoots
			}
			if r.TotalTargets < 2 || !outside {
				t.Fatalf("应报出工作区之外的目标：%+v", r.Targets)
			}
		})
	}
}

func TestRunEmptyVariableCollapses(t *testing.T) {
	for _, shell := range shells(t) {
		t.Run(filepath.Base(shell), func(t *testing.T) {
			dir := fixture(t)
			// $target 没定义 ⇒ 路径塌成 "\build"（当前盘符根下的 build）——预演必须把真实路径报出来。
			r := Run(context.Background(), Request{Shell: shell, Cwd: dir, Command: `Remove-Item -Recurse -Force "$target\build"`})
			mustExist(t, dir, "build/a.js")
			if !r.Ran {
				t.Fatalf("应当预演：%+v", r)
			}
			text := r.Render(4000)
			t.Log(text)
			if strings.Contains(strings.ToLower(text), strings.ToLower(filepath.Join(dir, "build"))) {
				t.Fatalf("空变量的路径不该落回工作目录：\n%s", text)
			}
		})
	}
}

func TestRunRefusesUnsafeCommands(t *testing.T) {
	for _, shell := range shells(t) {
		t.Run(filepath.Base(shell), func(t *testing.T) {
			dir := fixture(t)
			unsafe := []string{
				"cmd /c rd /s /q build",                                // 外部程序
				"[IO.File]::Delete('keep.txt'); rm build",              // .NET 方法
				"(Get-Item keep.txt).Delete()",                         // 实例方法
				"rm build; 'x' > keep.txt",                             // 写文件重定向
				"rm build -WhatIf:$false",                              // 显式关掉 WhatIf
				"$WhatIfPreference = $false; rm keep.txt",              // 改偏好
				"$c = 'Remove-Item'; & $c keep.txt",                    // 动态调用
				"Invoke-Expression 'Remove-Item keep.txt'",             // 不支持 WhatIf 的执行器
				"rm build; .\\cleanup.ps1",                             // 运行脚本文件
				"$env:PATH += ';C:\\x'; rm build; nosuchtool-vtl keep", // 找不到的命令
			}
			for _, command := range unsafe {
				r := Run(context.Background(), Request{Shell: shell, Cwd: dir, Command: command})
				if r.Ran || r.Skipped == "" {
					t.Errorf("不安全的命令不该预演：%q → %+v", command, r)
				}
			}
			mustExist(t, dir, "build/a.js", "keep.txt")
			if b, _ := os.ReadFile(filepath.Join(dir, "keep.txt")); string(b) != "xx" {
				t.Fatalf("keep.txt 被改了：%q", b)
			}
		})
	}
}

func TestRunAllowsPipelinesAndFunctions(t *testing.T) {
	for _, shell := range shells(t) {
		t.Run(filepath.Base(shell), func(t *testing.T) {
			dir := fixture(t)
			command := "function Clean([string]$p) { Get-ChildItem -LiteralPath $p -Recurse -File | Where-Object { $_.Extension -eq '.js' } | Remove-Item -Force }\nClean (Join-Path (Get-Location) 'build')"
			r := Run(context.Background(), Request{Shell: shell, Cwd: dir, Command: command})
			mustExist(t, dir, "build/a.js", "build/b.js", "build/sub/c.js")
			if !r.Ran || r.TotalTargets != 3 {
				t.Fatalf("管道 + 自定义函数应预演出 3 个文件：%+v", r)
			}
		})
	}
}

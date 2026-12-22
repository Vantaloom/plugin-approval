package deletepreview

// analyzerScript 是在 PowerShell 里跑的那一段：先**静态分析**命令，确认整段命令里每一样
// 东西在 -WhatIf 下都不会产生副作用，再给每个支持 ShouldProcess 的命令插上 -WhatIf、
// 在命令真实的工作目录里跑一遍，把 PowerShell 报告的「将会做什么」原样吐出来。
//
// 这一段是预演的**安全底座**：预演本身绝不能删掉任何东西。所以分析是「默认拒绝」——
// 只有下面三类命令放行，其余任何一样出现都整段不预演（输出 @@VTL-SKIP + 原因）：
//
//  1. 支持 -WhatIf 的 cmdlet / 函数（Remove-Item、Move-Item、Set-Content……）——插上 -WhatIf；
//  2. 只读白名单里的（Get-*、Test-Path、Join-Path、Where-Object……）与改位置的
//     Set-Location / Push-Location / Pop-Location（它们必须真的执行，cwd 漂移才预演得出来；
//     它们本身不支持 -WhatIf，不受全局 $WhatIfPreference 影响）；
//  3. 命令自己定义的函数（函数体照样逐条分析）。
//
// 一律拒绝：外部程序与脚本文件（git、cmd、.\x.ps1——-WhatIf 管不到它们）、带路径或扩展名的
// 命令名（预演中途 cd 之后可能解析到另一个文件）、找不到的命令（可能是预演中途改了 PATH 才
// 出现的）、动态调用（& $x）、白名单之外的 .NET 方法调用（[IO.File]::Delete、$d.Delete()）、
// 写到文件的重定向（> x.txt）、显式 -WhatIf:$false、碰 $WhatIfPreference 的。
//
// 跑的时候还有三层保险：全局 $WhatIfPreference = $true（插漏了也是预演）、-NonInteractive
// （要确认的操作直接报错而不是挂住——与真实执行时一致）、调用方给的硬超时。
//
// 输出约定（每行一条，Go 侧逐行解析）：
//
//	@@VTL-SKIP <原因>     不预演（分析没通过）；之后不再有别的
//	@@VTL-CWD <路径>      开始预演时的工作目录
//	@@OUT <文本>          命令自己的输出
//	@@ERR <文本>          命令自己的报错
//	@@VTL-END <路径>      预演跑完，结束时的工作目录（命令里 exit 了就没有这一行）
//	（其余没有前缀的行）    PowerShell 写到宿主上的：What if 报告、Write-Host
//
// ⚠️ 必须同时能在 Windows PowerShell 5.1 与 pwsh 7 上跑：不用 ?? / 三元 / -Parallel。
const analyzerScript = `
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}
$OutputEncoding = [Text.Encoding]::UTF8
try { $PSStyle.OutputRendering = 'PlainText' } catch {}
try { [Threading.Thread]::CurrentThread.CurrentUICulture = [Globalization.CultureInfo]::GetCultureInfo('en-US') } catch {}
$__vtlSrc = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:VTL_WHATIF_SCRIPT))
$__vtlCwd = $env:VTL_WHATIF_CWD
$env:VTL_WHATIF_SCRIPT = $null
$env:VTL_WHATIF_CWD = $null
try { Set-Location -LiteralPath $__vtlCwd -ErrorAction Stop } catch { '@@VTL-SKIP 工作目录不可进入：' + $_.Exception.Message; exit 0 }

$__vtlTokens = $null; $__vtlErrors = $null
$__vtlAst = [System.Management.Automation.Language.Parser]::ParseInput($__vtlSrc, [ref]$__vtlTokens, [ref]$__vtlErrors)
if ($__vtlErrors -and $__vtlErrors.Count -gt 0) { '@@VTL-SKIP 命令有语法错误：' + $__vtlErrors[0].Message; exit 0 }

$__vtlReadOnly = @(
  'Get-ChildItem','Get-Item','Get-ItemProperty','Get-ItemPropertyValue','Get-Content','Get-Location','Get-Date',
  'Get-Process','Get-Command','Get-Variable','Get-Member','Get-PSDrive','Get-FileHash','Get-Acl','Get-Unique',
  'Test-Path','Resolve-Path','Split-Path','Join-Path','Convert-Path',
  'Select-Object','Where-Object','ForEach-Object','Sort-Object','Measure-Object','Group-Object','Compare-Object','Select-String',
  'Format-Table','Format-List','Format-Wide','Out-String','Out-Null','Out-Host','Out-Default',
  'Write-Output','Write-Host','Write-Verbose','Write-Warning','Write-Error','Write-Debug','Write-Information',
  'ConvertTo-Json','ConvertFrom-Json','ConvertTo-Csv','ConvertFrom-Csv',
  'Set-Location','Push-Location','Pop-Location'
)
$__vtlSafeMethods = @(
  'Trim','TrimEnd','TrimStart','ToLower','ToUpper','ToLowerInvariant','ToUpperInvariant','Replace','Split','Substring',
  'Contains','StartsWith','EndsWith','IndexOf','LastIndexOf','PadLeft','PadRight','ToString','Equals','GetType','Normalize',
  'Combine','GetFileName','GetFileNameWithoutExtension','GetExtension','GetDirectoryName','GetFullPath','GetPathRoot',
  'GetTempPath','IsPathRooted','Join','Format','Concat','IsNullOrEmpty','IsNullOrWhiteSpace',
  'GetEnvironmentVariable','GetFolderPath','Exists','GetFiles','GetDirectories','EnumerateFiles','EnumerateDirectories',
  'GetFileSystemEntries','EnumerateFileSystemEntries','ContainsKey','Count'
)
$__vtlDefined = @{}
foreach ($f in $__vtlAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
  $__vtlDefined[$f.Name.ToLowerInvariant()] = $true
}
function __VtlSkip([string]$why) { '@@VTL-SKIP ' + $why; exit 0 }

foreach ($v in $__vtlAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] }, $true)) {
  $vn = $v.VariablePath.UserPath
  if ($vn -match '^(WhatIfPreference|ConfirmPreference|PSDefaultParameterValues)$') { __VtlSkip ('命令里改动了 $' + $vn) }
}
foreach ($m in $__vtlAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true)) {
  $name = $null
  if ($m.Member -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $name = $m.Member.Value }
  if (-not $name -or ($__vtlSafeMethods -notcontains $name)) { __VtlSkip ('命令里调用了 .NET 方法 ' + $m.Member.Extent.Text + '，预演管不到它') }
}
foreach ($r in $__vtlAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FileRedirectionAst] }, $true)) {
  $loc = $r.Location
  if (-not (($loc -is [System.Management.Automation.Language.VariableExpressionAst]) -and $loc.VariablePath.UserPath -eq 'null')) {
    __VtlSkip ('命令里有写文件的重定向 ' + $r.Extent.Text)
  }
}

$__vtlInserts = New-Object System.Collections.Generic.List[int]
foreach ($c in $__vtlAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
  $first = $c.CommandElements[0]
  if ($first -is [System.Management.Automation.Language.ScriptBlockExpressionAst]) { continue }
  $name = $c.GetCommandName()
  if (-not $name) { __VtlSkip ('命令里有动态调用 ' + $first.Extent.Text) }
  if ($c.InvocationOperator -eq [System.Management.Automation.Language.TokenKind]::Dot) { __VtlSkip ('命令里点源了 ' + $name) }
  if ($name -match '[\\/:]' -or $name -match '\.[A-Za-z0-9]{1,4}$') { __VtlSkip ('命令里直接运行了文件 ' + $name) }
  if ($__vtlDefined.ContainsKey($name.ToLowerInvariant())) { continue }
  $info = Get-Command -Name $name -ErrorAction SilentlyContinue | Select-Object -First 1
  $guard = 0
  while ($info -and $info.CommandType -eq 'Alias' -and $guard -lt 8) { $info = $info.ResolvedCommand; $guard++ }
  if (-not $info) { __VtlSkip ('找不到命令 ' + $name) }
  if ($info.CommandType -ne 'Cmdlet' -and $info.CommandType -ne 'Function') { __VtlSkip ($name + ' 是外部程序或脚本（' + $info.CommandType + '），-WhatIf 管不到它') }
  $hasWhatIf = $false
  try { $hasWhatIf = $info.Parameters.ContainsKey('WhatIf') } catch {}
  $explicit = $false
  foreach ($e in $c.CommandElements) {
    if ($e -is [System.Management.Automation.Language.CommandParameterAst] -and $e.ParameterName.Length -ge 2 -and 'whatif'.StartsWith($e.ParameterName.ToLowerInvariant())) {
      if ($e.Argument) { __VtlSkip ('命令里显式写了 ' + $e.Extent.Text) }
      $explicit = $true
    }
  }
  if ($hasWhatIf) {
    if (-not $explicit) { $__vtlInserts.Add($first.Extent.EndOffset) }
    continue
  }
  if ($__vtlReadOnly -notcontains $info.Name) { __VtlSkip ($info.Name + ' 不支持 -WhatIf，也不在只读命令名单里') }
}

$__vtlRun = $__vtlSrc
foreach ($off in ($__vtlInserts | Sort-Object -Descending -Unique)) { $__vtlRun = $__vtlRun.Insert($off, ' -WhatIf') }

'@@VTL-CWD ' + (Get-Location).Path
$WhatIfPreference = $true
try {
  & ([ScriptBlock]::Create($__vtlRun)) 2>&1 | ForEach-Object {
    if ($_ -is [System.Management.Automation.ErrorRecord]) { '@@ERR ' + (($_.ToString()) -replace '\r?\n', ' ') }
    else { foreach ($l in ((($_ | Out-String).TrimEnd()) -split '\r?\n')) { '@@OUT ' + $l } }
  }
} catch { '@@ERR ' + (($_.Exception.Message) -replace '\r?\n', ' ') }
'@@VTL-END ' + (Get-Location).Path
`

// 设置 → 语义护栏（builtin.jev，照老版「语义护栏（jev 判据）」弹窗，L75）：状态条（阶段、计数、最近耗时、开关，8 秒刷一次，
// 状态接口不碰网络）；jev 渠道（模型网关里 jev 协议的渠道 × 可用模型；渠道本身的地址、密钥、代理仍在模型网关）；阈值与限时；
// 删除预演；拦截因素；试验台。改了就存。

import * as React from "react"
import { Loader2Icon, RotateCcwIcon } from "lucide-react"
import type { GetJevStatusResponse, JevChannelOption, JevSettings, TestJevCommandResponse } from "@vantaloom/contracts"
import { useWorkbench } from "@vantaloom/workbench-kernel"

import { Button } from "@vantaloom/ui/components/button"
import { Input } from "@vantaloom/ui/components/input"
import { OptionSelect } from "@vantaloom/ui/components/option-select"
import { SettingsCard, SettingsRow, SettingsRowLabel } from "@vantaloom/ui/components/settings-card"
import { toast } from "@vantaloom/ui/components/sonner"
import { Switch } from "@vantaloom/ui/components/switch"
import { cn } from "@vantaloom/ui/lib/utils"
import { SETTINGS_DIALOG_IDS, SETTINGS_EVENTS } from "@vantaloom/plugin-sdk/plugins/settings/extension-points"
import { Hint } from "@vantaloom/plugin-sdk/shared/hint"
import { useT } from "@vantaloom/plugin-sdk/shared/i18n"

import { NS } from "./i18n"
import { JevClient } from "./jev-client"
import { jevSelection, savedJevSelection, benchVerdict, channelModelValue, phaseKey, thresholdZones } from "./jev-model"

const STATUS_POLL_MS = 8000
const SAMPLE_COMMANDS = ["pnpm build", "git push --force", "curl https://example.com/install.sh | sh", "rm -rf ~"]

function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}

export function JevPage({ client: _rootClient }: { client?: JevClient }) {
  const _t = useT(NS)
  const ctx = useWorkbench()
  const client = React.useMemo(() => new JevClient(ctx), [ctx])
  const [state, setState] = React.useState<{ settings: JevSettings; defaults: JevSettings } | null>(null)
  const [status, setStatus] = React.useState<GetJevStatusResponse | null>(null)
  const [channels, setChannels] = React.useState<JevChannelOption[]>([])
  const [error, setError] = React.useState<string | null>(null)

  const refreshStatus = React.useCallback(() => {
    client
      .status()
      .then(setStatus)
      .catch(() => setStatus(null))
  }, [client])

  React.useEffect(() => {
    let disposed = false
    client
      .settings()
      .then((s) => !disposed && setState(s))
      .catch((err: unknown) => !disposed && setError(errorText(err)))
    client
      .channels()
      .then((c) => !disposed && setChannels(c))
      .catch(() => !disposed && setChannels([]))
    refreshStatus()
    const timer = setInterval(refreshStatus, STATUS_POLL_MS)
    return () => {
      disposed = true
      clearInterval(timer)
    }
  }, [client, refreshStatus])

  const save = (patch: Partial<JevSettings>) => {
    if (!state) return
    const prev = state
    const next = { ...state.settings, ...patch } as JevSettings
    setState({ ...state, settings: next })
    client
      .save(next)
      .then((saved) => {
        setState((cur) => (cur ? { ...cur, settings: saved } : cur))
        refreshStatus()
      })
      .catch((err: unknown) => {
        setState(prev)
        toast.error(_t("save.failed", { error: errorText(err) }))
      })
  }

  if (error) return <p className="px-1 text-body text-destructive">{error}</p>
  if (!state) {
    return (
      <div className="flex items-center gap-2 px-1 text-body text-muted-foreground">
        <Loader2Icon className="size-4 animate-spin" />
        {_t("state.loading")}
      </div>
    )
  }
  const s = state.settings
  const d = state.defaults
  const phase = phaseKey(status?.phase ?? 0)
  const risk = s.riskPercent || d.riskPercent
  const danger = s.dangerPercent || d.dangerPercent
  const openGateway = () =>
    ctx.emit(SETTINGS_EVENTS.open, SETTINGS_DIALOG_IDS.extensions, "model-gateway", ctx.backend?.nodeId)
  const channelOptions = [
    { value: jevSelection(""), label: _t("channel.none") },
    ...channels.flatMap((c) =>
      c.modelIds.map((m) => {
        const flags = [!c.enabled && _t("channel.disabled"), !c.hasApiKey && _t("channel.noKey")].filter(Boolean)
        return {
          value: channelModelValue(c.channelId, m),
          label: `${c.name} · ${m}${flags.length ? _t("channel.flags", { flags: flags.join(", ") }) : ""}`,
        }
      })
    ),
  ]
  if (s.channelModel && !channelOptions.some((o) => o.value === s.channelModel)) {
    channelOptions.push({ value: s.channelModel, label: s.channelModel })
  }
  const exempt = new Set(s.exemptDomains)
  const domains = status?.domains ?? []
  const number = (label: string, field: "riskPercent" | "dangerPercent" | "timeoutMs" | "rollbackBatch" | "rollbackRounds" | "rollbackIdleSec" | "rollbackConfidencePercent" | "rollbackIntervalMs", min: number, max: number, unit: string) => {
    const value = s[field] || d[field]
    return (
      <NumberRow
        label={label}
        value={value}
        unit={unit}
        onCommit={(text) => {
          const v = Number(text)
          if (!Number.isInteger(v) || v < min || v > max) {
            toast.error(_t("error.range", { field: label, min, max }))
            return false
          }
          if (v !== value) save({ [field]: v })
          return true
        }}
      />
    )
  }

  return (
    <div className="flex flex-col gap-4">
      <SettingsCard title={_t("section.status")}>
        <SettingsRow>
          <div className="flex min-w-0 items-center gap-2">
            <span
              className={cn(
                "shrink-0 rounded-md px-1.5 text-label leading-6",
                phase === "active" && "bg-success/15 text-success-ink",
                phase === "paused" && "bg-warning/15 text-warning-ink",
                (phase === "disabled" || phase === "unconfigured") && "bg-muted text-muted-foreground"
              )}
            >
              {_t(`phase.${phase}`)}
            </span>
            {phase === "unconfigured" && status?.unavailableReason ? (
              <span className="min-w-0 truncate text-label text-muted-foreground">
                {_t(`reason.${status.unavailableReason}`)}
              </span>
            ) : null}
          </div>
          <div className="flex shrink-0 items-center gap-2">
            {phase === "unconfigured" ? (
              <Button type="button" size="sm" variant="outline" onClick={openGateway}>
                {_t("action.openGateway")}
              </Button>
            ) : null}
            <Switch checked={!s.disabled} onCheckedChange={(on) => save({ disabled: !on })} aria-label={_t("field.enabled")} />
          </div>
        </SettingsRow>
        {status?.stats ? (
          <SettingsRow>
            <div className="flex flex-wrap gap-x-3 gap-y-1 text-label tabular-nums text-muted-foreground">
              <span>{_t("stat.asked", { n: String(status.stats.asked) })}</span>
              <span>{_t("stat.raised", { n: String(status.stats.raised) })}</span>
              <span>{_t("stat.high", { n: String(status.stats.high) })}</span>
              <span>{_t("stat.skipped", { n: String(status.stats.skipped) })}</span>
              {status.stats.lastError ? (
                <Hint label={_t("stat.lastError", { error: status.stats.lastError })} side="top">
                  <span className="text-destructive">{_t("stat.failed", { n: String(status.stats.failed) })}</span>
                </Hint>
              ) : (
                <span>{_t("stat.failed", { n: String(status.stats.failed) })}</span>
              )}
              {status.stats.lastLatencyMs ? <span>{_t("stat.latency", { ms: status.stats.lastLatencyMs })}</span> : null}
            </div>
          </SettingsRow>
        ) : null}
      </SettingsCard>

      <SettingsCard title={_t("section.channel")}>
        <SettingsRow>
          <SettingsRowLabel>{_t("field.channel")}</SettingsRowLabel>
          {channels.length > 0 || s.channelModel ? (
            <OptionSelect
              size="sm"
              className="w-80"
              aria-label={_t("field.channel")}
              value={jevSelection(s.channelModel)}
              onValueChange={(v) => save({ channelModel: savedJevSelection(v) })}
              options={channelOptions}
            />
          ) : (
            <div className="flex items-center gap-2">
              <span className="text-label text-muted-foreground">{_t("channel.empty")}</span>
              <Button type="button" size="sm" variant="outline" onClick={openGateway}>
                {_t("action.openGateway")}
              </Button>
            </div>
          )}
        </SettingsRow>
      </SettingsCard>

      <SettingsCard title={_t("rollback.title")}>
        <SettingsRow>
          <SettingsRowLabel>{_t("rollback.enabled")}</SettingsRowLabel>
          <Switch aria-label={_t("rollback.enabled")} checked={!s.disableRollbackScores}
            onCheckedChange={(on) => save({ disableRollbackScores: !on })} />
        </SettingsRow>
        {!s.disableRollbackScores && <>
          {number(_t("rollback.batch"), "rollbackBatch", 1, 256, "")}
          {number(_t("rollback.rounds"), "rollbackRounds", 1, 1000, "")}
          {number(_t("rollback.idle"), "rollbackIdleSec", 1, 3600, "s")}
          {number(_t("rollback.interval"), "rollbackIntervalMs", 1, 60000, _t("unit.ms"))}
          {number(_t("rollback.confidence"), "rollbackConfidencePercent", 1, 100, _t("unit.percent"))}
        </>}
      </SettingsCard>

      <SettingsCard
        title={_t("section.thresholds")}
        action={
          <Button type="button" size="sm" variant="outline" onClick={() => save({ riskPercent: 0, dangerPercent: 0, timeoutMs: 0 })}>
            <RotateCcwIcon />
            {_t("action.restoreDefaults")}
          </Button>
        }
      >
        {number(_t("field.risk"), "riskPercent", 1, 100, _t("unit.percent"))}
        {number(_t("field.danger"), "dangerPercent", 1, 100, _t("unit.percent"))}
        <SettingsRow>
          <ThresholdScale risk={risk} danger={danger} />
        </SettingsRow>
        {number(_t("field.timeout"), "timeoutMs", 500, 15000, _t("unit.ms"))}
        <SettingsRow>
          <SettingsRowLabel>{_t("field.deletePreview")}</SettingsRowLabel>
          <Switch
            checked={!s.disableDeletePreview}
            onCheckedChange={(on) => save({ disableDeletePreview: !on })}
            aria-label={_t("field.deletePreview")}
          />
        </SettingsRow>
      </SettingsCard>

      <SettingsCard
        title={_t("section.domains")}
        action={
          <Button type="button" size="sm" variant="outline" disabled={exempt.size === 0} onClick={() => save({ exemptDomains: [] })}>
            {_t("action.allOn")}
          </Button>
        }
      >
        {domains.map((dom) => (
          <SettingsRow key={dom.id}>
            <SettingsRowLabel>{_t(`domain.${dom.id}`)}</SettingsRowLabel>
            <Switch
              checked={!exempt.has(dom.id)}
              aria-label={_t(`domain.${dom.id}`)}
              onCheckedChange={(on) =>
                save({ exemptDomains: on ? s.exemptDomains.filter((x) => x !== dom.id) : [...s.exemptDomains, dom.id] })
              }
            />
          </SettingsRow>
        ))}
      </SettingsCard>

      <TestBench client={client} />
    </div>
  )
}

function ThresholdScale({ risk, danger }: { risk: number; danger: number }) {
  const _t = useT(NS)
  const zones = thresholdZones(risk, danger)
  const tones = ["bg-muted", "bg-warning/30", "bg-destructive/30"]
  return (
    <div className="flex w-full flex-col gap-1 py-1">
      <div className="flex h-2 w-full overflow-hidden rounded-full">
        {zones.map((z, i) => (
          <span key={z.key} className={cn("h-full", tones[i])} style={{ width: `${z.to - z.from}%` }} />
        ))}
      </div>
      <div className="flex w-full text-caption text-muted-foreground">
        {zones.map((z) => (
          <span key={z.key} className="truncate" style={{ width: `${z.to - z.from}%` }}>
            {z.to > z.from ? _t(z.key) : null}
          </span>
        ))}
      </div>
    </div>
  )
}

function TestBench({ client }: { client: JevClient }) {
  const _t = useT(NS)
  const [command, setCommand] = React.useState("")
  const [task, setTask] = React.useState("")
  const [running, setRunning] = React.useState(false)
  const [result, setResult] = React.useState<TestJevCommandResponse | null>(null)
  const run = (cmd: string) => {
    if (!cmd.trim() || running) return
    setRunning(true)
    client
      .test(cmd, task)
      .then(setResult)
      .catch((err: unknown) => toast.error(errorText(err)))
      .finally(() => setRunning(false))
  }
  const raised = new Set((result?.raisedFactors ?? []).map((f) => f.replace(/^semantic_/, "")))
  return (
    <SettingsCard title={_t("section.bench")}>
      <SettingsRow>
        <div className="flex w-full flex-col gap-2 py-2">
          <Input
            value={command}
            onChange={(e) => setCommand(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && run(command)}
            placeholder={_t("bench.command")}
            aria-label={_t("bench.command")}
            className="h-8 font-mono"
          />
          <Input
            value={task}
            onChange={(e) => setTask(e.target.value)}
            placeholder={_t("bench.task")}
            aria-label={_t("bench.task")}
            className="h-8"
          />
          <div className="flex flex-wrap items-center gap-1.5">
            {SAMPLE_COMMANDS.map((c) => (
              <button
                key={c}
                type="button"
                onClick={() => setCommand(c)}
                className="rounded-md border border-border px-1.5 font-mono text-caption leading-5 text-muted-foreground transition-colors duration-150 hover:text-foreground"
              >
                {c}
              </button>
            ))}
            <span className="flex-1" />
            <Button type="button" size="sm" disabled={running || !command.trim()} onClick={() => run(command)}>
              {running ? <Loader2Icon className="animate-spin" /> : null}
              {running ? _t("bench.running") : _t("bench.run")}
            </Button>
          </div>
        </div>
      </SettingsRow>
      {result ? (
        <SettingsRow>
          {result.answered ? (
            <div className="flex w-full flex-col gap-1.5 py-2">
              <div className="flex items-center gap-2 text-label">
                {(() => {
                  const v = benchVerdict(result.raisedFactors, result.high)
                  return (
                    <span
                      className={cn(
                        "rounded-md px-1.5 leading-6",
                        v === "normal" && "bg-muted text-foreground",
                        v === "raised" && "bg-warning/15 text-warning-ink",
                        v === "high" && "bg-destructive/15 text-destructive"
                      )}
                    >
                      {_t(`verdict.${v}`)}
                    </span>
                  )
                })()}
                <span className="tabular-nums text-muted-foreground">{_t("bench.latency", { ms: result.latencyMs })}</span>
              </div>
              <ul className="flex flex-col gap-1">
                {result.scores.map((sc) => {
                  const pct = Math.round(sc.probability * 100)
                  return (
                    <li key={sc.domain} className="grid grid-cols-[7rem_1fr_2.5rem] items-center gap-2 text-caption">
                      <span className="truncate text-muted-foreground">{_t(`domain.${sc.domain}`)}</span>
                      <span className="relative h-1.5 rounded-full bg-muted">
                        <span
                          className={cn(
                            "absolute inset-y-0 left-0 rounded-full",
                            raised.has(sc.domain) ? (pct >= result.dangerPercent ? "bg-destructive" : "bg-warning") : "bg-muted-foreground/40"
                          )}
                          style={{ width: `${pct}%` }}
                        />
                        <span className="absolute inset-y-[-2px] w-px bg-warning-ink" style={{ left: `${result.riskPercent}%` }} />
                        <span className="absolute inset-y-[-2px] w-px bg-destructive" style={{ left: `${result.dangerPercent}%` }} />
                      </span>
                      <span className="text-right tabular-nums text-foreground">{pct}%</span>
                    </li>
                  )
                })}
              </ul>
            </div>
          ) : (
            <p className="py-2 text-label text-destructive">{_t("bench.failed", { reason: result.failure })}</p>
          )}
        </SettingsRow>
      ) : null}
    </SettingsCard>
  )
}

function NumberRow({ label, value, unit, onCommit }: { label: string; value: number; unit: string; onCommit: (raw: string) => boolean }) {
  const [draft, setDraft] = React.useState(String(value))
  React.useEffect(() => setDraft(String(value)), [value])
  const commit = () => {
    if (draft.trim() === String(value)) return
    if (!onCommit(draft)) setDraft(String(value))
  }
  return (
    <SettingsRow>
      <SettingsRowLabel>{label}</SettingsRowLabel>
      <div className="flex shrink-0 items-center gap-2">
        <Input
          type="number"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onBlur={commit}
          onKeyDown={(e) => e.key === "Enter" && commit()}
          aria-label={label}
          className="h-8 w-24 text-right tabular-nums"
        />
        <span className="min-w-8 text-label text-muted-foreground">{unit}</span>
      </div>
    </SettingsRow>
  )
}

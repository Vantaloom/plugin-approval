// 设置 → 智能体安全（builtin.auto-approval，照老版「智能体安全」面板，L75）：顶部裁决路径；命令审批；打断频率；护栏时长
// 与次数；硬拒绝与免批（含机械风险因素弹窗、去语义护栏页）。改了就存（就地保存，失败回滚）。
// 不在这里的老版项：审批卡超时在「需要你的输入」页；审批命令解释与写权限边界没搬。

import * as React from "react"
import { ArrowRightIcon, Loader2Icon, RotateCcwIcon, TriangleAlertIcon } from "lucide-react"
import type { AutoApprovalSettings } from "@vantaloom/contracts"
import { useKernelPlugins, useWorkbench } from "@vantaloom/workbench-kernel"

import { Button } from "@vantaloom/ui/components/button"
import { CodeEditor } from "@vantaloom/ui/components/code-editor"
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@vantaloom/ui/components/dialog"
import { NumberInput } from "@vantaloom/ui/components/number-input"
import { OptionSelect } from "@vantaloom/ui/components/option-select"
import { SettingsCard, SettingsRow, SettingsRowLabel } from "@vantaloom/ui/components/settings-card"
import { toast } from "@vantaloom/ui/components/sonner"
import { Switch } from "@vantaloom/ui/components/switch"
import { cn } from "@vantaloom/ui/lib/utils"
import { useModelGatewayValue, type ModelGatewayFrontendService } from "@vantaloom/plugin-sdk/plugins/model-gateway/api"
import { SETTINGS_DIALOG_IDS, SETTINGS_EVENTS } from "@vantaloom/plugin-sdk/plugins/settings/extension-points"
import { useT } from "@vantaloom/plugin-sdk/shared/i18n"

import { AutoApprovalClient, type SafetySettingsState } from "./client"
import { NS } from "./i18n"
import { factorsOn, hardRefuseOn, pathLane } from "./safety-model"

const JEV_PLUGIN_ID = "builtin.jev"
const JEV_PAGE_ID = "jev"
const EFFORTS = ["", "none", "minimal", "low", "medium", "high", "xhigh"] as const
const JEV_DIALECT = "typesafe-systemone"

function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}

const selectChatModels = (s: ModelGatewayFrontendService) => s.usableChannelModels()
const selectChannels = (s: ModelGatewayFrontendService) => s.channels()

export function SafetyPage({
  client: _rootClient,
  jevReady: _rootJevReady,
}: {
  client?: AutoApprovalClient
  jevReady?: () => Promise<boolean>
}) {
  const _t = useT(NS)
  const ctx = useWorkbench()
  const client = React.useMemo(() => new AutoApprovalClient(ctx), [ctx])
  const jevReady = React.useCallback(() => client.jevReady(), [client])
  const [state, setState] = React.useState<SafetySettingsState | null>(null)
  const [error, setError] = React.useState<string | null>(null)
  const [reload, setReload] = React.useState(0)
  const [jevOk, setJevOk] = React.useState(false)
  const [factorsOpen, setFactorsOpen] = React.useState(false)
  const [promptOpen, setPromptOpen] = React.useState(false)
  const kernelPlugins = useKernelPlugins()
  const jevPlugin = kernelPlugins.some((p) => p.id === JEV_PLUGIN_ID && p.wanted)
  const models = useModelGatewayValue(selectChatModels)
  const channels = useModelGatewayValue(selectChannels)

  React.useEffect(() => {
    let disposed = false
    client
      .settings()
      .then((s) => !disposed && setState(s))
      .catch((err: unknown) => !disposed && setError(errorText(err)))
    return () => {
      disposed = true
    }
  }, [client, reload])
  React.useEffect(() => {
    let disposed = false
    if (!jevPlugin) {
      setJevOk(false)
      return
    }
    jevReady()
      .then((ok) => !disposed && setJevOk(ok))
      .catch(() => !disposed && setJevOk(false))
    return () => {
      disposed = true
    }
  }, [jevPlugin, jevReady])

  const save = (patch: Partial<AutoApprovalSettings>) => {
    if (!state) return
    const prev = state
    const next = { ...state.settings, ...patch } as AutoApprovalSettings
    setState({ ...state, settings: next })
    client
      .save(next)
      .then((saved) => setState((cur) => (cur ? { ...cur, settings: saved } : cur)))
      .catch((err: unknown) => {
        setState(prev)
        toast.error(_t("save.failed", { error: errorText(err) }))
      })
  }

  if (error) return (
    <div className="space-y-2 rounded-xl border border-warning/40 bg-warning/5 p-3" role="alert">
      <p className="text-body font-medium">{_t("load.failure")}</p>
      <p className="text-label text-muted-foreground">{_t("load.hint")}</p>
      <Button size="xs" variant="outline" onClick={() => { setError(null); setReload((n) => n + 1) }}>{_t("load.retry")}</Button>
    </div>
  )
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
  const jevDialectChannels = new Set(channels.filter((c) => c.dialectId === JEV_DIALECT).map((c) => c.channelId))
  const modelOptions = [
    { value: "", label: _t("model.none") },
    ...models
      .filter((m) => !jevDialectChannels.has(m.channelId))
      .map((m) => ({ value: m.qualifiedId, label: `${m.displayName || m.modelId} · ${m.channelName}` })),
  ]
  if (s.approvalModel && !modelOptions.some((o) => o.value === s.approvalModel)) {
    modelOptions.push({ value: s.approvalModel, label: s.approvalModel })
  }
  const openJev = () => ctx.emit(SETTINGS_EVENTS.open, SETTINGS_DIALOG_IDS.extensions, JEV_PAGE_ID)
  const segmented = <V extends string>(value: V, options: ReadonlyArray<{ value: V; label: string }>, onPick: (v: V) => void) => (
    <div className="inline-flex items-center rounded-lg border border-border bg-muted/50 p-0.5">
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          aria-pressed={value === o.value}
          onClick={() => value !== o.value && onPick(o.value)}
          className={cn(
            "h-7 rounded-md px-2.5 text-label transition-colors duration-150",
            value === o.value ? "bg-background text-foreground shadow-xs" : "text-muted-foreground hover:text-foreground"
          )}
        >
          {o.label}
        </button>
      ))}
    </div>
  )
  const toggle = (label: string, on: boolean, onChange: (on: boolean) => void) => (
    <SettingsRow>
      <SettingsRowLabel>{label}</SettingsRowLabel>
      <Switch checked={on} onCheckedChange={onChange} aria-label={label} />
    </SettingsRow>
  )
  const number = (label: string, field: keyof AutoApprovalSettings, min: number, max: number, unit: string) => {
    const raw = s[field] as number
    const value = raw || (d[field] as number)
    return (
      <SettingsRow>
        <SettingsRowLabel>{label}</SettingsRowLabel>
        <NumberInput
          aria-label={label}
          value={value}
          min={min}
          max={max}
          unit={unit}
          onCommit={(v) => save({ [field]: v } as Partial<AutoApprovalSettings>)}
          onInvalid={() => toast.error(_t("error.range", { field: label, min, max }))}
          className="w-28"
        />
      </SettingsRow>
    )
  }
  const hasScreener = jevOk || Boolean(s.approvalModel)

  return (
    <div className="flex flex-col gap-4">
      <SettingsCard title={_t("path.title")}>
        {(["approval", "auto", "danger"] as const).map((mode) => (
          <SettingsRow key={mode}>
            <SettingsRowLabel>{_t(`path.${mode}`)}</SettingsRowLabel>
            <div className="flex min-w-0 flex-wrap items-center justify-end gap-1 text-label">
              {pathLane(mode, s, jevOk).map((step, i) => (
                <React.Fragment key={step}>
                  {i > 0 ? <ArrowRightIcon className="size-3 shrink-0 text-muted-foreground" /> : null}
                  <span className="rounded-md bg-muted px-1.5 leading-6 text-foreground">{_t(step)}</span>
                </React.Fragment>
              ))}
            </div>
          </SettingsRow>
        ))}
        <SettingsRow>
          <div className="flex flex-wrap gap-1 text-caption text-muted-foreground">
            <span className="rounded-md bg-muted px-1.5 leading-5">
              {_t("path.factors", { on: factorsOn(s, state.tunableRiskFactors), total: state.tunableRiskFactors.length })}
            </span>
            <span className="rounded-md bg-muted px-1.5 leading-5">{_t("path.hardRefuse", { on: hardRefuseOn(s) })}</span>
            <span className="rounded-md bg-muted px-1.5 leading-5">
              {_t("path.readOnly")} {_t(s.disableReadOnlyAllowlist ? "path.off" : "path.on")}
            </span>
            <span className="rounded-md bg-muted px-1.5 leading-5">
              {_t("path.appeals")} {_t(s.disableCommandAppeals ? "path.off" : "path.on")}
            </span>
          </div>
        </SettingsRow>
      </SettingsCard>

      {!hasScreener ? (
        <div className="flex items-center gap-2 rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-body text-warning-ink">
          <TriangleAlertIcon className="size-4 shrink-0" />
          <span className="min-w-0 flex-1">{_t("warn.noScreener")}</span>
          {jevPlugin ? (
            <Button type="button" size="sm" variant="outline" onClick={openJev}>
              {_t("warn.openJev")}
            </Button>
          ) : null}
        </div>
      ) : null}

      <SettingsCard title={_t("section.approval")}>
        <SettingsRow>
          <SettingsRowLabel>{_t("field.model")}</SettingsRowLabel>
          <OptionSelect
            size="sm"
            className="w-72"
            aria-label={_t("field.model")}
            value={s.approvalModel}
            onValueChange={(v) => save({ approvalModel: v })}
            options={modelOptions}
          />
        </SettingsRow>
        <SettingsRow>
          <SettingsRowLabel>{_t("field.effort")}</SettingsRowLabel>
          <OptionSelect
            size="sm"
            className="w-40"
            aria-label={_t("field.effort")}
            value={s.approvalEffort}
            onValueChange={(v) => save({ approvalEffort: v })}
            options={EFFORTS.map((e) => ({ value: e, label: _t(e ? `effort.${e}` : "effort.default") }))}
          />
        </SettingsRow>
        <SettingsRow>
          <SettingsRowLabel>{_t("field.prompt")}</SettingsRowLabel>
          <div className="flex items-center gap-2">
            <span className="text-label text-muted-foreground">{_t(s.approvalPrompt ? "prompt.filled" : "prompt.empty")}</span>
            <Button type="button" size="sm" variant="outline" onClick={() => setPromptOpen(true)}>
              {_t("prompt.edit")}
            </Button>
          </div>
        </SettingsRow>
      </SettingsCard>

      <SettingsCard title={_t("section.interrupts")}>
        {toggle(_t("field.prefilter"), !s.disableAcceptEditsPrefilter, (on) => save({ disableAcceptEditsPrefilter: !on }))}
        <SettingsRow>
          <SettingsRowLabel>{_t("field.dangerReview")}</SettingsRowLabel>
          {segmented(
            s.dangerReview === "window" ? "window" : "reflection",
            [
              { value: "reflection", label: _t("dangerReview.reflection") },
              { value: "window", label: _t("dangerReview.window") },
            ],
            (v) => save({ dangerReview: v })
          )}
        </SettingsRow>
        {toggle(_t("field.appeals"), !s.disableCommandAppeals, (on) => save({ disableCommandAppeals: !on }))}
        <SettingsRow>
          <SettingsRowLabel>{_t("field.windowTimeout")}</SettingsRowLabel>
          {segmented(
            s.dangerTimeoutAction === "reject" ? "reject" : "approve",
            [
              { value: "approve", label: _t("windowTimeout.approve") },
              { value: "reject", label: _t("windowTimeout.reject") },
            ],
            (v) => save({ dangerTimeoutAction: v })
          )}
        </SettingsRow>
      </SettingsCard>

      <SettingsCard
        title={_t("section.durations")}
        action={
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => save({ autoHumanWaitSec: 0, dangerWindowSec: 0, approvalJudgeTimeoutSec: 0, maxCommandAppeals: 0 })}
          >
            <RotateCcwIcon />
            {_t("action.restoreDefaults")}
          </Button>
        }
      >
        {number(_t("field.autoHumanWait"), "autoHumanWaitSec", 5, 3600, _t("unit.seconds"))}
        {number(_t("field.dangerWindow"), "dangerWindowSec", 3, 600, _t("unit.seconds"))}
        {number(_t("field.judgeTimeout"), "approvalJudgeTimeoutSec", 5, 600, _t("unit.seconds"))}
        {number(_t("field.maxAppeals"), "maxCommandAppeals", 1, 5, _t("unit.times"))}
      </SettingsCard>

      <SettingsCard title={_t("section.hardRefuse")}>
        {toggle(_t("field.mechanicalHardRefuse"), !s.disableMechanicalHardRefuse, (on) => save({ disableMechanicalHardRefuse: !on }))}
        {toggle(_t("field.readOnlyAllowlist"), !s.disableReadOnlyAllowlist, (on) => save({ disableReadOnlyAllowlist: !on }))}
        {toggle(_t("field.refuseInjection"), !s.disableHardRefuseInjection, (on) => save({ disableHardRefuseInjection: !on }))}
        {toggle(_t("field.refuseRepoDestroy"), !s.disableHardRefuseRepoDestroy, (on) => save({ disableHardRefuseRepoDestroy: !on }))}
        {toggle(_t("field.refuseDownloadExec"), !s.disableHardRefuseDownloadExec, (on) => save({ disableHardRefuseDownloadExec: !on }))}
        {jevPlugin ? (
          <SettingsRow>
            <SettingsRowLabel>{_t("field.semanticGuardrail")}</SettingsRowLabel>
            <Button type="button" size="sm" variant="outline" onClick={openJev}>
              {_t("action.open")}
            </Button>
          </SettingsRow>
        ) : null}
        <SettingsRow>
          <SettingsRowLabel>{_t("field.riskFactors")}</SettingsRowLabel>
          <div className="flex items-center gap-2">
            <span className="text-label tabular-nums text-muted-foreground">
              {factorsOn(s, state.tunableRiskFactors)}/{state.tunableRiskFactors.length}
            </span>
            <Button type="button" size="sm" variant="outline" onClick={() => setFactorsOpen(true)}>
              {_t("action.open")}
            </Button>
          </div>
        </SettingsRow>
      </SettingsCard>

      <RiskFactorsDialog
        open={factorsOpen}
        onOpenChange={setFactorsOpen}
        tunable={state.tunableRiskFactors}
        disabled={s.disabledRiskFactors}
        onChange={(disabledRiskFactors) => save({ disabledRiskFactors })}
      />
      <PromptDialog
        open={promptOpen}
        onOpenChange={setPromptOpen}
        value={s.approvalPrompt}
        onSave={(approvalPrompt) => save({ approvalPrompt })}
      />
    </div>
  )
}

function RiskFactorsDialog({
  open,
  onOpenChange,
  tunable,
  disabled,
  onChange,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  tunable: readonly string[]
  disabled: readonly string[]
  onChange: (disabled: string[]) => void
}) {
  const _t = useT(NS)
  const off = new Set(disabled)
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent aria-describedby={undefined} className="max-w-lg">
        <DialogHeader>
          <DialogTitle>{_t("factors.title")}</DialogTitle>
        </DialogHeader>
        <DialogBody>
          <SettingsCard>
            {tunable.map((f) => (
              <SettingsRow key={f}>
                <SettingsRowLabel>{_t(`factor.${f}`)}</SettingsRowLabel>
                <Switch
                  checked={!off.has(f)}
                  aria-label={_t(`factor.${f}`)}
                  onCheckedChange={(on) => onChange(on ? disabled.filter((x) => x !== f) : [...disabled, f])}
                />
              </SettingsRow>
            ))}
          </SettingsCard>
        </DialogBody>
        <DialogFooter>
          <Button type="button" variant="outline" disabled={disabled.length === 0} onClick={() => onChange([])}>
            {_t("action.allOn")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function PromptDialog({
  open,
  onOpenChange,
  value,
  onSave,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  value: string
  onSave: (value: string) => void
}) {
  const _t = useT(NS)
  const [draft, setDraft] = React.useState(value)
  React.useEffect(() => {
    if (open) setDraft(value)
  }, [open, value])
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent aria-describedby={undefined} className="max-w-lg">
        <DialogHeader>
          <DialogTitle>{_t("field.prompt")}</DialogTitle>
        </DialogHeader>
        <DialogBody>
          <CodeEditor
            value={draft}
            onChange={setDraft}
            placeholder={_t("prompt.placeholder")}
            aria-label={_t("field.prompt")}
            minRows={8}
            maxRows={16}
          />
        </DialogBody>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            {_t("prompt.cancel")}
          </Button>
          <Button
            type="button"
            onClick={() => {
              onSave(draft.trim())
              onOpenChange(false)
            }}
          >
            {_t("prompt.save")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

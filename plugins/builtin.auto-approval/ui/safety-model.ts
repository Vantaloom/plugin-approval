// 智能体安全页与审批记录的纯逻辑（可单测）：裁决路径、开关计数、记录里的各段耗时与字段。

/** 设置里这页用到的字段（与 AutoApprovalSettings 同名）。 */
export interface SafetyView {
  approvalModel: string
  disableAcceptEditsPrefilter: boolean
  dangerReview: string
  disableCommandAppeals: boolean
  disabledRiskFactors: readonly string[]
  disableReadOnlyAllowlist: boolean
  disableMechanicalHardRefuse: boolean
  disableHardRefuseInjection: boolean
  disableHardRefuseRepoDestroy: boolean
  disableHardRefuseDownloadExec: boolean
}

/** 一种模式下，一条有风险的命令依次经过哪些环节（i18n 键，path.*）。 */
export function pathLane(mode: "approval" | "auto" | "danger", s: SafetyView, jevReady: boolean): string[] {
  if (mode === "danger") return ["path.direct"]
  if (mode === "approval") {
    const steps = ["path.mechanical"]
    if (s.approvalModel && !s.disableAcceptEditsPrefilter) steps.push("path.prefilter")
    steps.push("path.human")
    return steps
  }
  const steps = ["path.mechanical"]
  if (jevReady) steps.push("path.jev")
  else if (s.approvalModel) steps.push("path.standIn")
  else steps.push("path.noScreener")
  steps.push(s.dangerReview === "window" ? "path.window" : "path.reflection")
  return steps
}

/** 硬拒绝开着几道（机械 + 三类 AI，共 4）。 */
export function hardRefuseOn(s: SafetyView): number {
  return [
    !s.disableMechanicalHardRefuse,
    !s.disableHardRefuseInjection,
    !s.disableHardRefuseRepoDestroy,
    !s.disableHardRefuseDownloadExec,
  ].filter(Boolean).length
}

/** 机械风险因素开着几个。 */
export function factorsOn(s: SafetyView, tunable: readonly string[]): number {
  const off = new Set(s.disabledRiskFactors)
  return tunable.filter((f) => !off.has(f)).length
}

/** 毫秒 → 「240 ms」/「3.4 s」。 */
export function formatMs(ms: number): string {
  if (ms < 1000) return `${Math.max(0, Math.round(ms))} ms`
  return `${(ms / 1000).toFixed(1)} s`
}

/** 审批记录里与这页相关的字段（与 GateRecord 同名）。 */
export interface RecordView {
  outcome: string
  gate: string
  decidedBy: string
  totalMs: number
  jevMs: number
  judgeMs: number
  reflectionMs: number
  humanMs: number
  retried: boolean
  retryCount: number
  fellBackToLlm: boolean
  reflectionVerdict: string
  reflectionRounds: number
  jevAbsentReason: string
}

/** 「代码: 原文」：JEV 没答上来、反思没有结论时，代码有译文，原文照写。 */
export function splitReason(value: string): { code: string; detail: string } {
  const at = value.indexOf(": ")
  return at < 0 ? { code: value, detail: "" } : { code: value.slice(0, at), detail: value.slice(at + 2) }
}

/**
 * 「代码: 原文」写给人看：代码换成译文，原文跟在后面。JEV 没配置时后面跟的是内部代号，不写；反思没有结论的几种原因有自己的译文，
 * 真实报错照原文。
 */
export function reasonText(prefix: "jevAbsent" | "reflection", value: string, tr: (key: string, params?: Record<string, string>) => string): string {
  const { code, detail } = splitReason(value)
  const known = (key: string, fallback: string) => (tr(key) === key ? fallback : tr(key))
  const reason = known(`${prefix}.${code}`, code)
  if (!detail || code === "unconfigured") return reason
  return tr("reason.withDetail", { reason, detail: known(`${prefix}.why.${detail}`, detail) })
}

/** 随调用一起带回来的审批经过（事件上的 approvalTrail）。 */
export interface CarriedTrail {
  source?: string
  record?: unknown
}

/** 这条调用要不要去取审批记录：写明了不归自动审批管的（危险模式、白名单、用户点的卡…）没有记录可取。 */
export function mayHaveRecord(trail: CarriedTrail | undefined): boolean {
  return !trail?.source || trail.source === "gate"
}

/** 各段耗时（总耗时之外，0 的不列），i18n 键 + 毫秒。 */
export function timeParts(r: RecordView): Array<{ key: string; ms: number }> {
  const parts: Array<{ key: string; ms: number }> = []
  if (r.jevMs > 0) parts.push({ key: "time.jev", ms: r.jevMs })
  if (r.judgeMs > 0) parts.push({ key: "time.judge", ms: r.judgeMs })
  if (r.reflectionMs > 0) parts.push({ key: "time.reflection", ms: r.reflectionMs })
  if (r.humanMs > 0) parts.push({ key: "time.human", ms: r.humanMs })
  return parts
}

/** 结果的语气：执行 = 平常，拒绝 / 硬拒绝 = 红。 */
export function outcomeTone(outcome: string): "ok" | "danger" {
  return outcome === "executed" ? "ok" : "danger"
}

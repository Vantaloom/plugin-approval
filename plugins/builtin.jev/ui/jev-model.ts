// 语义护栏页的纯逻辑（可单测）：状态条阶段、试验台结论、刻度条上的三段。

export type JevPhaseKey = "unconfigured" | "disabled" | "paused" | "active"

/** 后端 JevPhase 枚举值 → 页面阶段（照老版：未配置 / 已关闭 / 暂停中 / 正在把关）。 */
export function phaseKey(phase: number): JevPhaseKey {
  switch (phase) {
    case 2:
      return "disabled"
    case 3:
      return "paused"
    case 4:
      return "active"
    default:
      return "unconfigured"
  }
}

/** 试验台的结论：有域抬级 + 最高域过高置信线 = 高置信；有域抬级 = 抬到风险；否则照常执行。 */
export function benchVerdict(raised: readonly string[], high: boolean): "normal" | "raised" | "high" {
  if (high) return "high"
  return raised.length > 0 ? "raised" : "normal"
}

/** 试验台没有结论的原因：「代码: 原文」。没配置时原文是渠道的问题代号，换成状态条上的说法；真实报错照原文。 */
export function benchFailure(failure: string, tr: (key: string) => string): string {
  const at = failure.indexOf(": ")
  const code = at < 0 ? failure : failure.slice(0, at)
  const detail = at < 0 ? "" : failure.slice(at + 2)
  if (code === "unconfigured") return detail ? tr(`reason.${detail}`) : tr("phase.unconfigured")
  if (code === "timeout") return tr("bench.timeout")
  if (code === "cancelled") return tr("bench.cancelled")
  return detail || tr("bench.noReason")
}

/** 刻度条：0–升级阈值照常执行、升级阈值–高置信进审查门、高置信以上交代理复核（百分比宽度）。 */
export function thresholdZones(risk: number, danger: number): Array<{ key: string; from: number; to: number }> {
  const r = Math.max(0, Math.min(100, risk))
  const d = Math.max(r, Math.min(100, danger))
  return [
    { key: "zone.normal", from: 0, to: r },
    { key: "zone.review", from: r, to: d },
    { key: "zone.reflect", from: d, to: 100 },
  ]
}

// Radix reserves "" for clearing the trigger. Real selections contain "::".
const NO_CHANNEL = "__jev_unbound__"

export function jevSelection(channelModel: string): string {
  return channelModel || NO_CHANNEL
}

export function savedJevSelection(value: string): string {
  return value === NO_CHANNEL ? "" : value
}

/** 渠道 × 模型 → 选项值 `<渠道 id>::<模型 id>`。 */
export function channelModelValue(channelId: string, modelId: string): string {
  return `${channelId}::${modelId}`
}

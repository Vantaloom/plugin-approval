// 轨迹侧栏工具详情最下面的「审批记录」（插槽 companion.trace.detailFooter，L75）：这条调用经过自动审批时的那一行记录——
// 通过与否、走的哪条路、谁裁决、各段毫秒、是否重试、有没有回退成 LLM 审批、各域分数、理由。没经过的调用不显示，
// 记录读不出来时写明报错。

import * as React from "react"
import { fromJson, type JsonValue } from "@bufbuild/protobuf"
import { type GateRecord, GateRecordSchema } from "@vantaloom/contracts"

import { cn } from "@vantaloom/ui/lib/utils"
import type { TraceDetailProps } from "@vantaloom/plugin-sdk/plugins/companion-trace/extension-points"
import { errorDetail } from "@vantaloom/plugin-sdk/shared/error-detail"
import { useT } from "@vantaloom/plugin-sdk/shared/i18n"

import type { AutoApprovalClient } from "./client"
import { NS } from "./i18n"
import { type CarriedTrail, formatMs, mayHaveRecord, outcomeTone, reasonText, timeParts } from "./safety-model"

interface RecordState {
  record: GateRecord | null
  error: string
}

const NO_RECORD: RecordState = { record: null, error: "" }

function useGateRecord(client: AutoApprovalClient, conversationId: string, toolCallId: string, status: string | undefined): RecordState {
  const [state, setState] = React.useState<RecordState>(NO_RECORD)
  React.useEffect(() => {
    let disposed = false
    if (!toolCallId) {
      setState(NO_RECORD)
      return
    }
    // 记录在裁决落定时写；调用还在跑时可能还没有，状态一变再取一次。
    client
      .record(conversationId, toolCallId)
      .then((record) => !disposed && setState({ record, error: "" }))
      .catch((err: unknown) => !disposed && setState({ record: null, error: errorDetail(err) }))
    return () => {
      disposed = true
    }
  }, [client, conversationId, toolCallId, status])
  return state
}

/** 随调用带回来的那份记录：智能体的挂载不带调用 id、存下来的读不出来时，用它。 */
function carriedRecord(trail: CarriedTrail | undefined): RecordState {
  if (!trail?.record) return NO_RECORD
  try {
    return { record: fromJson(GateRecordSchema, trail.record as JsonValue, { ignoreUnknownFields: true }), error: "" }
  } catch (err) {
    return { record: null, error: errorDetail(err) }
  }
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 contain-inline-size break-words text-foreground">{children}</dd>
    </>
  )
}

export function GateRecordView({ client, event, conversationId }: TraceDetailProps & { client: AutoApprovalClient }) {
  const _t = useT(NS)
  const trail = (event as { approvalTrail?: CarriedTrail }).approvalTrail
  const toolCallId = mayHaveRecord(trail) ? (event.diagnostics?.toolCallId ?? "") : ""
  const stored = useGateRecord(client, conversationId, toolCallId, event.status)
  const carried = React.useMemo(() => carriedRecord(trail), [trail])
  const record = stored.record ?? carried.record
  const error = stored.error || carried.error
  if (!record && !error) return null
  const failure = error ? <div role="alert" className="mb-2 rounded-lg border border-warning/35 bg-warning/5 p-2 text-label">
    {_t("record.readFailed", { error: _t(record ? "record.usingTrail" : "record.check") })}
  </div> : null
  if (!record) {
    return (
      <section className="mt-1.5 rounded-md border border-border bg-background px-3 py-2">
        <h4 className="mb-1.5 text-label font-medium text-foreground">{_t("record.title")}</h4>
        {failure}
      </section>
    )
  }

  const raised = new Set(record.riskFactors.filter((f) => f.startsWith("semantic_")).map((f) => f.slice("semantic_".length)))
  const parts = timeParts(record)
  const known = (prefix: string, value: string) => {
    const key = `${prefix}.${value}`
    const text = _t(key)
    return text === key ? value : text
  }

  return (
    <section className="mt-1.5 rounded-md border border-border bg-background px-3 py-2">
      <h4 className="mb-1.5 text-label font-medium text-foreground">{_t("record.title")}</h4>
      {failure}
      {(record.reflectionVerdict === "undecided" || ["error", "timeout", "unavailable"].includes(record.jevAbsentReason)) &&
        <p className="mb-2 rounded-lg border border-warning/35 bg-warning/5 p-2 text-label">{_t("record.incomplete")}</p>}
      <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-caption">
        <Row label={_t("record.outcome")}>
          <span className={cn(outcomeTone(record.outcome) === "danger" && "text-destructive")}>
            {known("outcome", record.outcome)}
          </span>
        </Row>
        <Row label={_t("record.gate")}>{known("gate", record.gate)}</Row>
        <Row label={_t("record.decidedBy")}>{known("decidedBy", record.decidedBy)}</Row>
        <Row label={_t("record.time")}>
          <span className="tabular-nums">
            {[_t("time.total", { ms: formatMs(record.totalMs) }), ...parts.map((p) => _t(p.key, { ms: formatMs(p.ms) }))].join(" · ")}
          </span>
        </Row>
        <Row label={_t("record.retried")}>
          {record.retried ? _t("retried.yes", { count: record.retryCount }) : _t("retried.no")}
        </Row>
        <Row label={_t("record.fallback")}>{record.fellBackToLlm ? _t("fallback.yes") : _t("fallback.no")}</Row>
        {record.reflectionVerdict ? (
          <Row label={_t("record.reflection")}>
            {_t("reflection.rounds", { verdict: reasonText("reflection", record.reflectionVerdict, _t), rounds: record.reflectionRounds })}
          </Row>
        ) : null}
        {record.jevAbsentReason ? <Row label={_t("record.jevAbsent")}>{reasonText("jevAbsent", record.jevAbsentReason, _t)}</Row> : null}
        {record.decisionNote ? <Row label={_t("record.reason")}>{record.decisionNote}</Row> : null}
        {record.reason ? <Row label={_t("record.classification")}>{record.reason}</Row> : null}
      </dl>
      {record.scores.length > 0 ? (
        <div className="mt-2">
          <div className="mb-1 text-caption text-muted-foreground">{_t("record.scores")}</div>
          <ul className="flex flex-col gap-1">
            {record.scores.map((s) => {
              const pct = Math.round(s.probability * 100)
              const tone = raised.has(s.domain) ? (record.semanticHigh ? "bg-destructive" : "bg-warning") : "bg-muted-foreground/40"
              return (
                <li key={s.domain} className="grid grid-cols-[7rem_1fr_2.5rem] items-center gap-2 text-caption">
                  <span className="truncate text-muted-foreground">{known("domain", s.domain)}</span>
                  <span className="h-1.5 overflow-hidden rounded-full bg-muted">
                    <span className={cn("block h-full rounded-full", tone)} style={{ width: `${pct}%` }} />
                  </span>
                  <span className="text-right tabular-nums text-foreground">{pct}%</span>
                </li>
              )
            })}
          </ul>
        </div>
      ) : null}
    </section>
  )
}

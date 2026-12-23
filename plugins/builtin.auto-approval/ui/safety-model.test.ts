// 智能体安全页：裁决路径随设置变；审批记录：各段耗时只列非零的。

import assert from "node:assert/strict"
import { test } from "node:test"

import { factorsOn, formatMs, hardRefuseOn, mayHaveRecord, outcomeTone, pathLane, splitReason, timeParts, type SafetyView } from "./safety-model.ts"

const base: SafetyView = {
  approvalModel: "",
  disableAcceptEditsPrefilter: false,
  dangerReview: "",
  disableCommandAppeals: false,
  disabledRiskFactors: [],
  disableReadOnlyAllowlist: false,
  disableMechanicalHardRefuse: false,
  disableHardRefuseInjection: false,
  disableHardRefuseRepoDestroy: false,
  disableHardRefuseDownloadExec: false,
}

test("裁决路径", () => {
  assert.deepEqual(pathLane("approval", base, true), ["path.mechanical", "path.human"])
  assert.deepEqual(pathLane("approval", { ...base, approvalModel: "ch::m" }, true), ["path.mechanical", "path.prefilter", "path.human"])
  assert.deepEqual(pathLane("approval", { ...base, approvalModel: "ch::m", disableAcceptEditsPrefilter: true }, true), ["path.mechanical", "path.human"])
  assert.deepEqual(pathLane("auto", base, true), ["path.mechanical", "path.jev", "path.reflection"])
  assert.deepEqual(pathLane("auto", { ...base, approvalModel: "ch::m" }, false), ["path.mechanical", "path.standIn", "path.reflection"])
  assert.deepEqual(pathLane("auto", { ...base, dangerReview: "window" }, false), ["path.mechanical", "path.noScreener", "path.window"])
  assert.deepEqual(pathLane("danger", base, true), ["path.direct"])
})

test("开关计数", () => {
  assert.equal(hardRefuseOn(base), 4)
  assert.equal(hardRefuseOn({ ...base, disableMechanicalHardRefuse: true, disableHardRefuseInjection: true }), 2)
  assert.equal(factorsOn({ ...base, disabledRiskFactors: ["network_access"] }, ["network_access", "force_flag"]), 1)
})

test("审批记录：耗时与语气", () => {
  const rec = {
    outcome: "rejected",
    gate: "selfReflection",
    decidedBy: "self",
    totalMs: 4200,
    jevMs: 240,
    judgeMs: 0,
    reflectionMs: 3900,
    humanMs: 0,
    retried: true,
    retryCount: 1,
    fellBackToLlm: false,
    reflectionVerdict: "cancel",
    reflectionRounds: 2,
    jevAbsentReason: "",
  }
  assert.deepEqual(timeParts(rec), [
    { key: "time.jev", ms: 240 },
    { key: "time.reflection", ms: 3900 },
  ])
  assert.equal(formatMs(240), "240 ms")
  assert.equal(formatMs(3900), "3.9 s")
  assert.equal(outcomeTone("executed"), "ok")
  assert.equal(outcomeTone("refused"), "danger")
})

test("审批记录：没答上来的原因拆成代码和原文", () => {
  assert.deepEqual(splitReason("timeout"), { code: "timeout", detail: "" })
  assert.deepEqual(splitReason("error: HTTP 500: upstream"), { code: "error", detail: "HTTP 500: upstream" })
})

test("审批记录：没经过自动审批的不去取", () => {
  assert.equal(mayHaveRecord(undefined), true)
  assert.equal(mayHaveRecord({ source: "gate" }), true)
  assert.equal(mayHaveRecord({ source: "unrestricted" }), false)
  assert.equal(mayHaveRecord({ source: "user" }), false)
})

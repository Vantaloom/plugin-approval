// 语义护栏页：阶段、试验台结论、刻度条三段。

import assert from "node:assert/strict"
import { test } from "node:test"

import { MESSAGES } from "./i18n.ts"
import { jevSelection, savedJevSelection, benchFailure, benchVerdict, channelModelValue, phaseKey, thresholdZones } from "./jev-model.ts"

test("未绑定的 JEV 渠道在 Radix 中仍有非空选项，保存时还原空值", () => {
  assert.notEqual(jevSelection(""), "")
  for (const value of ["", "id::jev-latest", "legacy::missing"]) {
    assert.equal(savedJevSelection(jevSelection(value)), value)
  }
})

test("试验台没有结论：渠道问题写成话，不露代号，报错照原文", () => {
  const zh: Record<string, string> = MESSAGES.zh
  const tr = (key: string) => zh[key] ?? key
  assert.equal(benchFailure("unconfigured: channel_unset", tr), "还没选 jev 渠道")
  assert.equal(benchFailure("unconfigured", tr), "未配置 jev")
  assert.equal(benchFailure("timeout: context deadline exceeded", tr), "超时")
  assert.equal(benchFailure("error: HTTP 401: bad key", tr), "HTTP 401: bad key")
})

test("阶段", () => {
  assert.equal(phaseKey(0), "unconfigured")
  assert.equal(phaseKey(1), "unconfigured")
  assert.equal(phaseKey(2), "disabled")
  assert.equal(phaseKey(3), "paused")
  assert.equal(phaseKey(4), "active")
})

test("试验台结论", () => {
  assert.equal(benchVerdict([], false), "normal")
  assert.equal(benchVerdict(["semantic_malicious_code"], false), "raised")
  assert.equal(benchVerdict(["semantic_malicious_code"], true), "high")
})

test("刻度条", () => {
  assert.deepEqual(thresholdZones(25, 45), [
    { key: "zone.normal", from: 0, to: 25 },
    { key: "zone.review", from: 25, to: 45 },
    { key: "zone.reflect", from: 45, to: 100 },
  ])
  // 高置信线低于升级线时并到升级线上（不画负宽度）。
  assert.deepEqual(thresholdZones(60, 40)[1], { key: "zone.review", from: 60, to: 60 })
  assert.equal(channelModelValue("ch_jev", "jev-latest"), "ch_jev::jev-latest")
})

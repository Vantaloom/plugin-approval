// 自动审批（builtin.auto-approval，与同名后端插件一对，L75）：
//   · 设置 → 智能体安全（照老版「智能体安全」）；
//   · 轨迹侧栏工具详情最下面的「审批记录」（插槽 companion.trace.detailFooter）。
// 判定都在后端（harness 的策略门把审批模式与自动模式交给它）；这个插件停用 = 自动模式不可选（acp 的输入框据插件状态收起「自动」档），
// 审批模式回到 v3 原来的「每条命令弹卡」。

import { ShieldCheckIcon } from "lucide-react"
import type { Context } from "@vantaloom/workbench-kernel"

import { TRACE_SLOTS, type TraceDetailProps } from "@vantaloom/plugin-sdk/plugins/companion-trace/extension-points"
import {
  SETTINGS_DIALOG_IDS,
  SETTINGS_PAGE_GROUPS,
  settingsPagesList,
  type SettingsPageEntry,
} from "@vantaloom/plugin-sdk/plugins/settings/extension-points"
import { registerMessages, t } from "@vantaloom/plugin-sdk/shared/i18n"

import { AutoApprovalClient } from "./client"
import { GateRecordView } from "./gate-record-view"
import { MESSAGES, NS } from "./i18n"
import { SafetyPage } from "./safety-page"

const PLUGIN_ID = "builtin.auto-approval"

export const inject = ["ui", "backend", "conversations"]

export function apply(ctx: Context): void {
  ctx.effect(() => registerMessages(NS, MESSAGES, PLUGIN_ID))
  const client = new AutoApprovalClient(ctx)
  const jevReady = () => client.jevReady()
  const pageSpec: SettingsPageEntry = {
    id: "auto-approval",
    group: "extensions",
    order: 56,
    label: () => t(NS, "page.title"),
    icon: ShieldCheckIcon,
    description: () => t(NS, "page.description"),
    mode: "scroll",
    render: () => <SafetyPage client={client} jevReady={jevReady} />,
  }
  ctx.ui.contribute<SettingsPageEntry>(settingsPagesList(SETTINGS_DIALOG_IDS.extensions), pageSpec)
  ctx.ui.contribute<SettingsPageEntry>(settingsPagesList(SETTINGS_DIALOG_IDS.settings), {
    ...pageSpec,
    group: SETTINGS_PAGE_GROUPS.agent,
    requiresPin: true,
  })
  ctx.ui.contributeSlot<TraceDetailProps>(TRACE_SLOTS.detailFooter, {
    id: "auto-approval.record",
    order: 10,
    render: (props) => <GateRecordView client={client} {...props} />,
  })
}

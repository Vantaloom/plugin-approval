// JEV 判据（builtin.jev，与同名后端插件一对，L75）：设置 → 语义护栏（渠道、开关、阈值、限时、拦截因素、状态条、试验台）。
// 渠道本身（地址、密钥、代理）在模型网关；打分在后端（用到 JEV 的地方都经它的 ScoreCommand）。

import { RadarIcon } from "lucide-react"
import type { Context } from "@vantaloom/workbench-kernel"

import {
  SETTINGS_DIALOG_IDS,
  SETTINGS_PAGE_GROUPS,
  settingsPagesList,
  type SettingsPageEntry,
} from "@vantaloom/plugin-sdk/plugins/settings/extension-points"
import { registerMessages, t } from "@vantaloom/plugin-sdk/shared/i18n"

import { MESSAGES, NS } from "./i18n"
import { JevClient } from "./jev-client"
import { JevPage } from "./jev-page"

const PLUGIN_ID = "builtin.jev"

export const inject = ["ui", "backend"]

export function apply(ctx: Context): void {
  ctx.effect(() => registerMessages(NS, MESSAGES, PLUGIN_ID))
  const client = new JevClient(ctx)
  const pageSpec: SettingsPageEntry = {
    // 自动审批页「语义护栏 · 打开」翻到这一页（扩展弹窗里的页 id）。
    id: "jev",
    group: "extensions",
    order: 57,
    label: () => t(NS, "page.title"),
    icon: RadarIcon,
    description: () => t(NS, "page.description"),
    mode: "scroll",
    render: () => <JevPage client={client} />,
  }
  ctx.ui.contribute<SettingsPageEntry>(settingsPagesList(SETTINGS_DIALOG_IDS.extensions), pageSpec)
  ctx.ui.contribute<SettingsPageEntry>(settingsPagesList(SETTINGS_DIALOG_IDS.settings), {
    ...pageSpec,
    group: SETTINGS_PAGE_GROUPS.agent,
    requiresPin: true,
  })
}

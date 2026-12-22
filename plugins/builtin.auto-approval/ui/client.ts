// 后端 builtin.auto-approval 的 AutoApprovalService：设置读写、按工具调用 id 取审批记录。

import { create } from "@bufbuild/protobuf"
import {
  type AutoApprovalSettings,
  AutoApprovalService,
  AutoApprovalSettingsSchema,
  CommandMetaSchema,
  type GateRecord,
  GetAutoApprovalSettingsRequestSchema,
  GetGateRecordRequestSchema,
  GetJevStatusRequestSchema,
  JevPhase,
  JevService,
  QosTier,
  UpdateAutoApprovalSettingsRequestSchema,
} from "@vantaloom/contracts"
import type { Context } from "@vantaloom/workbench-kernel"

export interface SafetySettingsState {
  settings: AutoApprovalSettings
  defaults: AutoApprovalSettings
  tunableRiskFactors: readonly string[]
}

export class AutoApprovalClient {
  private readonly ctx: Context

  constructor(ctx: Context) {
    this.ctx = ctx
  }

  private rpc() {
    return this.ctx.backend.transport.client(AutoApprovalService)
  }

  async settings(): Promise<SafetySettingsState> {
    const res = await this.rpc().getAutoApprovalSettings(create(GetAutoApprovalSettingsRequestSchema, {}))
    if (!res.settings || !res.defaults) throw new Error("no settings")
    return { settings: res.settings, defaults: res.defaults, tunableRiskFactors: res.tunableRiskFactors }
  }

  async save(next: AutoApprovalSettings): Promise<AutoApprovalSettings> {
    const targetNode = this.ctx.backend?.nodeId || "local"
    const res = await this.rpc().updateAutoApprovalSettings(
      create(UpdateAutoApprovalSettingsRequestSchema, {
        meta: create(CommandMetaSchema, {
          commandId: crypto.randomUUID(),
          qos: QosTier.P1_CONTROL,
          targetNodeId: targetNode,
          clientSentAtUnixMs: BigInt(Date.now()),
        }),
        settings: create(AutoApprovalSettingsSchema, next),
      })
    )
    if (!res.settings) throw new Error("no settings")
    return res.settings
  }

  /** JEV 此刻在不在把关（配好了且开着；熔断暂停也算在）：裁决路径里写「jev 打分」还是别的。 */
  async jevReady(): Promise<boolean> {
    const res = await this.ctx.backend.transport.client(JevService).getJevStatus(create(GetJevStatusRequestSchema, {}))
    return res.phase === JevPhase.ACTIVE || res.phase === JevPhase.PAUSED
  }

  /** 这条工具调用的审批记录；没经过自动审批的为 null。记录在命令所在的那台机器上（会话的机器）。 */
  async record(conversationId: string, toolCallId: string): Promise<GateRecord | null> {
    const rawMachine = this.ctx.conversations.get(conversationId).record.machine
    const machine = this.ctx.backend?.normalizeNodeId
      ? this.ctx.backend.normalizeNodeId(rawMachine)
      : (rawMachine?.trim() || "local")
    const headers = machine !== "local" ? { "X-Vantaloom-Node-Id": machine } : undefined
    const res = await this.rpc().getGateRecord(create(GetGateRecordRequestSchema, { conversationId, toolCallId }), { headers })
    return res.record ?? null
  }
}

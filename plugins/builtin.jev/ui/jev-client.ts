// 后端 builtin.jev 的 JevService：设置、状态（不碰网络）、可选渠道、试验台。

import { create } from "@bufbuild/protobuf"
import {
  CommandMetaSchema,
  GetJevSettingsRequestSchema,
  GetJevStatusRequestSchema,
  type GetJevStatusResponse,
  type JevChannelOption,
  JevService,
  type JevSettings,
  JevSettingsSchema,
  ListJevChannelsRequestSchema,
  QosTier,
  TestJevCommandRequestSchema,
  type TestJevCommandResponse,
  UpdateJevSettingsRequestSchema,
} from "@vantaloom/contracts"
import type { Context } from "@vantaloom/workbench-kernel"

export class JevClient {
  private readonly ctx: Context

  constructor(ctx: Context) {
    this.ctx = ctx
  }

  private rpc() {
    return this.ctx.backend.transport.client(JevService)
  }

  async settings(): Promise<{ settings: JevSettings; defaults: JevSettings }> {
    const res = await this.rpc().getJevSettings(create(GetJevSettingsRequestSchema, {}))
    if (!res.settings || !res.defaults) throw new Error("no settings")
    return { settings: res.settings, defaults: res.defaults }
  }

  async save(next: JevSettings): Promise<JevSettings> {
    const targetNode = this.ctx.backend?.nodeId || "local"
    const res = await this.rpc().updateJevSettings(
      create(UpdateJevSettingsRequestSchema, {
        meta: create(CommandMetaSchema, {
          commandId: crypto.randomUUID(),
          qos: QosTier.P1_CONTROL,
          targetNodeId: targetNode,
          clientSentAtUnixMs: BigInt(Date.now()),
        }),
        settings: create(JevSettingsSchema, next),
      })
    )
    if (!res.settings) throw new Error("no settings")
    return res.settings
  }

  status(): Promise<GetJevStatusResponse> {
    return this.rpc().getJevStatus(create(GetJevStatusRequestSchema, {}))
  }

  async channels(): Promise<JevChannelOption[]> {
    return (await this.rpc().listJevChannels(create(ListJevChannelsRequestSchema, {}))).channels
  }

  test(command: string, task: string): Promise<TestJevCommandResponse> {
    return this.rpc().testJevCommand(create(TestJevCommandRequestSchema, { command, task }))
  }
}

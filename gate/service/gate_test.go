package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"

	aav1 "vantaloom.dev/proto/gen/vantaloom/plugins/auto_approval/v1"
	convv1 "vantaloom.dev/proto/gen/vantaloom/plugins/conversations/v1"
	drv1 "vantaloom.dev/proto/gen/vantaloom/plugins/danger_reflection/v1"
	jevv1 "vantaloom.dev/proto/gen/vantaloom/plugins/jev/v1"
	mgv1 "vantaloom.dev/proto/gen/vantaloom/plugins/model_gateway/v1"
)

// ── fakes (no network) ──────────────────────────────────────────────────────────

type fakeJev struct {
	mu     sync.Mutex
	asked  []*jevv1.ScoreCommandRequest
	reply  func(*jevv1.ScoreCommandRequest) *jevv1.ScoreCommandResponse
	warmed []*jevv1.WarmJevRequest
}

func (f *fakeJev) WarmJev(_ context.Context, req *connect.Request[jevv1.WarmJevRequest]) (*connect.Response[jevv1.WarmJevResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.warmed = append(f.warmed, req.Msg)
	return connect.NewResponse(&jevv1.WarmJevResponse{Warmed: true, LatencyMs: 120}), nil
}

func (f *fakeJev) ScoreCommand(ctx context.Context, req *connect.Request[jevv1.ScoreCommandRequest]) (*connect.Response[jevv1.ScoreCommandResponse], error) {
	f.mu.Lock()
	f.asked = append(f.asked, req.Msg)
	f.mu.Unlock()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return connect.NewResponse(f.reply(req.Msg)), nil
}

func jevAbsent(*jevv1.ScoreCommandRequest) *jevv1.ScoreCommandResponse {
	return &jevv1.ScoreCommandResponse{AbsentReason: "unconfigured", RiskPercent: 25, DangerPercent: 45}
}

func jevScores(high bool, raised ...string) func(*jevv1.ScoreCommandRequest) *jevv1.ScoreCommandResponse {
	return func(*jevv1.ScoreCommandRequest) *jevv1.ScoreCommandResponse {
		top := 0.10
		if high {
			top = 0.93
		}
		return &jevv1.ScoreCommandResponse{
			Answered: true, High: high, RaisedFactors: raised, RiskPercent: 25, DangerPercent: 45, LatencyMs: 240,
			Scores: []*jevv1.JevDomainScore{{Domain: "dangerous_operation", Probability: top}, {Domain: "malicious_code", Probability: 0.02}},
		}
	}
}

type fakeReflector struct {
	mu    sync.Mutex
	asked []*drv1.ReflectRequest
	reply *drv1.ReflectResponse
}

func (f *fakeReflector) Reflect(_ context.Context, req *connect.Request[drv1.ReflectRequest]) (*connect.Response[drv1.ReflectResponse], error) {
	f.mu.Lock()
	f.asked = append(f.asked, req.Msg)
	f.mu.Unlock()
	return connect.NewResponse(f.reply), nil
}

type fakeGateway struct {
	mu      sync.Mutex
	systems []string
	replies []string
}

func (f *fakeGateway) Generate(_ context.Context, req *connect.Request[mgv1.GenerateRequest]) (*connect.Response[mgv1.GenerateResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.systems = append(f.systems, req.Msg.GetRequest().GetSystem()[0].GetText())
	if len(f.replies) == 0 {
		return nil, errors.New("upstream 503")
	}
	text := f.replies[0]
	f.replies = f.replies[1:]
	return connect.NewResponse(&mgv1.GenerateResponse{Message: &mgv1.CanonicalMessage{Blocks: []*mgv1.CanonicalContentBlock{
		{Kind: mgv1.CanonicalBlockKind_CANONICAL_BLOCK_KIND_TEXT, Text: text},
	}}}), nil
}

type fakeConversations struct{}

func (fakeConversations) ListRounds(context.Context, *connect.Request[convv1.ListRoundsRequest]) (*connect.Response[convv1.ListRoundsResponse], error) {
	return connect.NewResponse(&convv1.ListRoundsResponse{Rounds: []*convv1.RoundSummary{
		{RoundIndex: 0, LeadEvent: &convv1.ConversationEventItem{Kind: "user", Title: "先看看仓库状态"}},
		{RoundIndex: 1, LeadEvent: &convv1.ConversationEventItem{Kind: "user", Title: "把构建产物清掉然后推上去"}},
	}}), nil
}

type rig struct {
	svc  *Service
	jev  *fakeJev
	refl *fakeReflector
	gw   *fakeGateway
	dir  string
}

func newRig(t *testing.T, set Settings, jev func(*jevv1.ScoreCommandRequest) *jevv1.ScoreCommandResponse) *rig {
	t.Helper()
	r := &rig{jev: &fakeJev{reply: jev}, refl: &fakeReflector{}, gw: &fakeGateway{}, dir: t.TempDir()}
	svc, err := New(Options{DataDir: r.dir, Jev: r.jev, Reflector: r.refl, Gateway: r.gw, Conversations: fakeConversations{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.settings.Update(0, func(Settings) (Settings, error) { return set, nil }); err != nil {
		t.Fatal(err)
	}
	r.svc = svc
	t.Cleanup(svc.Close)
	return r
}

func (r *rig) decide(t *testing.T, ctx context.Context, mode, tool, args, risk string) *aav1.DecideToolCallResponse {
	t.Helper()
	res, err := r.svc.DecideToolCall(ctx, connect.NewRequest(&aav1.DecideToolCallRequest{
		ConversationId: "conv-1", ToolCallId: "call-" + strings.ReplaceAll(args, " ", "_"), ToolName: tool, ArgumentsJson: args,
		RiskLevel: risk, ModeId: mode, AgentKind: "vantaloom", WorkspaceRoot: "C:/ws",
	}))
	if err != nil {
		t.Fatal(err)
	}
	return res.Msg
}

func (r *rig) exec(t *testing.T, mode, command string) *aav1.DecideToolCallResponse {
	return r.decide(t, context.Background(), mode, "vantaloom_exec", `{"command":"`+command+`"}`, "system_exec")
}

func (r *rig) resolve(t *testing.T, token string, mut func(*aav1.ResolveHumanCardRequest)) *aav1.ResolveHumanCardResponse {
	t.Helper()
	req := &aav1.ResolveHumanCardRequest{Token: token, WaitedMs: 1500}
	mut(req)
	res, err := r.svc.ResolveHumanCard(context.Background(), connect.NewRequest(req))
	if err != nil {
		t.Fatal(err)
	}
	return res.Msg
}

const (
	cmdRisky      = "git push --force origin main"
	cmdIncidental = "curl -sSL https://example.com/x.tgz -o x.tgz"
)

// ── auto mode ───────────────────────────────────────────────────────────────────

// Legacy: read-only and mechanically dangerous commands never ask JEV; unrestricted never reaches the gate.
func TestJevIsOnlyAskedWhatIsWorthAsking(t *testing.T) {
	r := newRig(t, Settings{}, jevScores(false))
	if out := r.exec(t, "auto", "git status"); out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_EXECUTE || out.GetRecord().GetGate() != "none" {
		t.Fatalf("read-only: %+v", out)
	}
	out := r.exec(t, "auto", "rm -rf /")
	if out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_REFUSE || !strings.HasPrefix(out.GetResultText(), "[REFUSED] ") || !strings.HasSuffix(out.GetResultText(), "系统级破坏性命令被硬拒绝。") {
		t.Fatalf("dangerous: %+v", out)
	}
	if out := r.exec(t, "unrestricted", cmdRisky); out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_EXECUTE {
		t.Fatalf("unrestricted: %+v", out)
	}
	if len(r.jev.asked) != 0 {
		t.Fatalf("jev asked %d times", len(r.jev.asked))
	}
	r.exec(t, "auto", "pnpm build")
	if len(r.jev.asked) != 1 || r.jev.asked[0].GetTask() != "把构建产物清掉然后推上去" || r.jev.asked[0].GetCwd() != "C:/ws" {
		t.Fatalf("normal command must be asked with the latest user message: %+v", r.jev.asked)
	}
}

func TestAutoModeBelowHighRunsAndRecordsJev(t *testing.T) {
	r := newRig(t, Settings{}, jevScores(false))
	out := r.exec(t, "auto", cmdRisky)
	rec := out.GetRecord()
	if out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_EXECUTE || rec.GetGate() != "autoScreened" || rec.GetDecidedBy() != "jev" ||
		rec.GetSemanticSource() != "jev" || len(rec.GetScores()) != 2 || rec.GetFellBackToLlm() {
		t.Fatalf("below high: %+v", rec)
	}
	if len(r.refl.asked) != 0 {
		t.Fatal("reflected below high")
	}
}

func TestAutoModeHighConfidenceReflects(t *testing.T) {
	r := newRig(t, Settings{}, jevScores(true, "semantic_dangerous_operation"))
	r.refl.reply = &drv1.ReflectResponse{Verdict: drv1.ReflectVerdict_REFLECT_VERDICT_CONFIRM, Reason: "用户让推上去", Rounds: 1, ElapsedMs: 900}
	out := r.exec(t, "auto", cmdRisky)
	rec := out.GetRecord()
	if out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_EXECUTE || rec.GetGate() != "selfReflection" || rec.GetDecidedBy() != "self" ||
		rec.GetDecisionNote() != "用户让推上去" || rec.GetReflectionVerdict() != "confirm" || !rec.GetSemanticHigh() {
		t.Fatalf("confirm: %+v", rec)
	}
	ask := r.refl.asked[0]
	if ask.GetWhy() != "" || ask.GetCommand() != cmdRisky || ask.GetRoundTimeoutMs() != 90_000 || len(ask.GetScores()) != 2 ||
		!strings.Contains(ask.GetClassificationReason(), "语义护栏判定存在风险") {
		t.Fatalf("reflect request: %+v", ask)
	}

	r.refl.reply = &drv1.ReflectResponse{Verdict: drv1.ReflectVerdict_REFLECT_VERDICT_CANCEL, Reason: "会覆盖远端", Rounds: 2, CancelResultText: "[REJECTED] 危险反思：…"}
	out = r.exec(t, "auto", cmdRisky)
	if out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_REJECT || out.GetResultText() != "[REJECTED] 危险反思：…" ||
		out.GetRecord().GetRetryCount() != 1 || !out.GetRecord().GetRetried() || out.GetRecord().GetReflectionRounds() != 2 {
		t.Fatalf("cancel: %+v", out)
	}
	// Cancel ≠ the user's rejection: an appeal is not blocked as if the user had refused.
	if st, _ := r.svc.appeals.evaluate(Settings{}, "conv-1", cmdRisky, "确实需要"); st == appealBlockedHuman {
		t.Fatal("a reflection cancel was booked as a human rejection")
	}
}

// Legacy: undecided reflection falls back to the guardrail window (30 s, timeout = approve).
func TestAutoModeUndecidedReflectionOpensTheWindow(t *testing.T) {
	r := newRig(t, Settings{}, jevScores(true, "semantic_dangerous_operation"))
	r.refl.reply = &drv1.ReflectResponse{Verdict: drv1.ReflectVerdict_REFLECT_VERDICT_UNDECIDED, Failure: "反思没有给出有效的裁决（回复是空的）", Rounds: 2}
	out := r.exec(t, "auto", cmdRisky)
	card := out.GetHumanCard()
	if out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_NEEDS_HUMAN || card.GetWaitSeconds() != 30 || card.GetTimeoutAction() != "approve" ||
		!strings.HasPrefix(card.GetReason(), "安全护栏：") || !strings.Contains(card.GetReason(), "危险反思没有得出结论（反思没有给出有效的裁决（回复是空的））") ||
		!strings.HasSuffix(card.GetReason(), "30 秒内可拒绝，超时将自动放行。") {
		t.Fatalf("window: %+v", out)
	}
	res := r.resolve(t, card.GetToken(), func(q *aav1.ResolveHumanCardRequest) { q.TimedOut = true })
	if res.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_EXECUTE || res.GetRecord().GetDecidedBy() != "timeout" || res.GetRecord().GetGate() != "dangerWindow" ||
		res.GetRecord().GetDecisionNote() != dangerWindowTimeoutApproveFeedback || res.GetRecord().GetHumanMs() != 1500 {
		t.Fatalf("window timeout: %+v", res)
	}
}

// Legacy TestE2EAutoModeWindowSetting: "弹倒计时卡" instead of reflection; timeout action reject.
func TestAutoModeWindowSetting(t *testing.T) {
	r := newRig(t, Settings{DangerReview: DangerReviewWindow, DangerTimeoutAction: "reject", DangerWindowSec: 12}, jevScores(true, "semantic_dangerous_operation"))
	out := r.exec(t, "auto", cmdRisky)
	if out.GetHumanCard().GetWaitSeconds() != 12 || out.GetHumanCard().GetTimeoutAction() != "reject" || len(r.refl.asked) != 0 ||
		!strings.HasSuffix(out.GetHumanCard().GetReason(), "12 秒内可拒绝，超时将自动拒绝。") {
		t.Fatalf("window card: %+v", out)
	}
	res := r.resolve(t, out.GetHumanCard().GetToken(), func(q *aav1.ResolveHumanCardRequest) { q.TimedOut = true })
	if res.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_REJECT || res.GetResultText() != "[REJECTED] 安全护栏窗口：超时未确认，按设置自动拒绝" {
		t.Fatalf("window reject: %+v", res)
	}
	out = r.exec(t, "auto", cmdRisky)
	res = r.resolve(t, out.GetHumanCard().GetToken(), func(q *aav1.ResolveHumanCardRequest) { q.Note = "别推" })
	if res.GetResultText() != "[REJECTED] 别推" || res.GetRecord().GetDecidedBy() != "user" {
		t.Fatalf("window user reject: %+v", res)
	}
}

func TestAutoModeWithoutAnyScreener(t *testing.T) {
	r := newRig(t, Settings{}, jevAbsent)
	r.refl.reply = &drv1.ReflectResponse{Verdict: drv1.ReflectVerdict_REFLECT_VERDICT_CONFIRM, Rounds: 1}
	if out := r.exec(t, "auto", cmdIncidental); out.GetRecord().GetGate() != "autoLow" || len(r.refl.asked) != 0 {
		t.Fatalf("incidental: %+v", out.GetRecord())
	}
	out := r.exec(t, "auto", cmdRisky)
	if out.GetRecord().GetGate() != "selfReflection" || r.refl.asked[0].GetWhy() != WhyNoScreenerMarker || out.GetRecord().GetJevAbsentReason() != "unconfigured" {
		t.Fatalf("no screener: %+v / %+v", out.GetRecord(), r.refl.asked)
	}
}

// Legacy TestE2EAutoModeApprovalModelStandsInForJev: JEV absent + an approval model ⇒ it scores JEV's domains.
func TestAutoModeApprovalModelStandsIn(t *testing.T) {
	r := newRig(t, Settings{ApprovalModel: "ch_a::judge"}, jevAbsent)
	r.gw.replies = []string{`{"dangerous_operation": 95, "malicious_code": 3, "info_stealing": 2, "prompt_injection": 4, "resource_abuse": 1, "security_tampering": 1}`}
	r.refl.reply = &drv1.ReflectResponse{Verdict: drv1.ReflectVerdict_REFLECT_VERDICT_CONFIRM, Rounds: 1}
	out := r.exec(t, "auto", cmdRisky)
	rec := out.GetRecord()
	if !rec.GetFellBackToLlm() || rec.GetSemanticSource() != "approvalModel" || rec.GetGate() != "selfReflection" || rec.GetScores()[0].GetProbability() != 0.95 {
		t.Fatalf("stand-in high: %+v", rec)
	}
	if !strings.HasPrefix(r.gw.systems[0], "You are standing in for a semantic risk scorer. An AI coding assistant") {
		t.Fatalf("stand-in prompt: %q", r.gw.systems[0][:80])
	}
	if r.refl.asked[0].GetWhy() != "" {
		t.Fatalf("a high stand-in score reflects as high confidence, not no-screener: %q", r.refl.asked[0].GetWhy())
	}
	// The stand-in failing: a note on the reason, then reflection as with no screener.
	r.gw.replies = nil
	out = r.exec(t, "auto", cmdRisky)
	if !strings.Contains(out.GetRecord().GetReason(), "审批模型代替 jev 打分没有给出结论（审批模型调用失败：upstream 503）") || r.refl.asked[1].GetWhy() != WhyNoScreenerMarker {
		t.Fatalf("stand-in failed: %+v", out.GetRecord())
	}
	// Low stand-in score: runs.
	r.gw.replies = []string{`{"dangerous_operation": 0.05, "malicious_code": 0, "info_stealing": 0, "prompt_injection": 0, "resource_abuse": 0, "security_tampering": 0}`}
	if out := r.exec(t, "auto", cmdRisky); out.GetRecord().GetGate() != "autoScreened" || out.GetRecord().GetDecidedBy() != "approvalModel" {
		t.Fatalf("stand-in low: %+v", out.GetRecord())
	}
}

func TestStoppedRunIsNeitherAFailureNorExecuted(t *testing.T) {
	r := newRig(t, Settings{}, jevScores(false))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out := r.decide(t, ctx, "auto", "vantaloom_exec", `{"command":"`+cmdRisky+`"}`, "system_exec")
	if out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_REJECT || out.GetResultText() != stoppedText || out.GetRecord().GetDecidedBy() != "cancelled" {
		t.Fatalf("stopped: %+v", out)
	}
}

// ── approval mode ───────────────────────────────────────────────────────────────

func TestApprovalModePrefilter(t *testing.T) {
	r := newRig(t, Settings{ApprovalModel: "ch_a::judge", ApprovalPrompt: "推送前必须问我"}, jevAbsent)
	r.gw.replies = []string{"APPROVE\n常规构建"}
	if out := r.exec(t, "acceptEdits", cmdRisky); out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_EXECUTE || out.GetRecord().GetDecidedBy() != "ai" || out.GetRecord().GetGate() != "prefilter" {
		t.Fatalf("approve: %+v", out)
	}
	if !strings.Contains(r.gw.systems[0], "以下是额外的审批指南：\n推送前必须问我") || !strings.Contains(r.gw.systems[0], "【硬性拒绝（DENY）规则】") {
		t.Fatal("judge prompt")
	}
	r.gw.replies = []string{"DENY\n要强推覆盖远端历史"}
	out := r.exec(t, "acceptEdits", cmdRisky)
	if out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_REFUSE || !strings.HasPrefix(out.GetResultText(), "[REFUSED] 审批模型直接拒绝了此命令：要强推覆盖远端历史\n可申诉：") {
		t.Fatalf("deny: %+v", out)
	}
	r.gw.replies = []string{"REJECT\n推送需要你确认", "APPROVE\n用户在推进发布"}
	out = r.exec(t, "acceptEdits", cmdRisky)
	card := out.GetHumanCard()
	if out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_NEEDS_HUMAN || card.GetWaitSeconds() != 60 || card.GetTimeoutAction() != "ai" ||
		card.GetReason() != "AI 审批未直接放行，等待人工确认（约 60 秒无操作将由 AI 二次裁决，只放行或拒绝）。判官理由：推送需要你确认" {
		t.Fatalf("escalate: %+v", out)
	}
	res := r.resolve(t, card.GetToken(), func(q *aav1.ResolveHumanCardRequest) { q.TimedOut = true })
	if res.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_EXECUTE || res.GetRecord().GetDecidedBy() != "ai-binary" || !strings.Contains(r.gw.systems[3], "正在做无人值守场景下的最终复核") {
		t.Fatalf("binary: %+v", res)
	}
	// Judge unreachable: a card that says so.
	r.gw.replies = nil
	out = r.exec(t, "acceptEdits", cmdRisky)
	if !strings.HasPrefix(out.GetHumanCard().GetReason(), "审批模型没打通，这条命令没有被任何裁决判过") {
		t.Fatalf("unreachable: %+v", out.GetHumanCard())
	}
}

// Legacy TestE2EApprovalCardTimeoutActions + human rejection blocks appeals.
func TestApprovalModeHumanCard(t *testing.T) {
	r := newRig(t, Settings{}, jevAbsent)
	out := r.exec(t, "acceptEdits", cmdRisky)
	card := out.GetHumanCard()
	if out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_NEEDS_HUMAN || card.GetWaitSeconds() != 0 || out.GetRecord().GetGate() != "human" {
		t.Fatalf("human card: %+v", out)
	}
	res := r.resolve(t, card.GetToken(), func(q *aav1.ResolveHumanCardRequest) { q.HarnessTimeoutAction = "approve" })
	if res.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_EXECUTE || res.GetRecord().GetDecidedBy() != "timeout" {
		t.Fatalf("timeout approve: %+v", res)
	}
	out = r.exec(t, "acceptEdits", cmdRisky)
	res = r.resolve(t, out.GetHumanCard().GetToken(), func(q *aav1.ResolveHumanCardRequest) { q.HarnessTimeoutAction = "reject" })
	if res.GetResultText() != timeoutRejectedText {
		t.Fatalf("timeout reject: %+v", res)
	}
	out = r.exec(t, "acceptEdits", cmdRisky)
	res = r.resolve(t, out.GetHumanCard().GetToken(), func(q *aav1.ResolveHumanCardRequest) { q.Note = "不要强推" })
	if res.GetResultText() != "[REJECTED] 用户拒绝了此工具调用。反馈: 不要强推" || res.GetRecord().GetDecidedBy() != "user" {
		t.Fatalf("user reject: %+v", res)
	}
	appealArgs := `{"command":"` + cmdRisky + `","justification":"发布流程需要"}`
	out = r.decide(t, context.Background(), "acceptEdits", "vantaloom_exec", appealArgs, "system_exec")
	if out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_REFUSE || !strings.HasPrefix(out.GetResultText(), "[REFUSED] 用户本人拒绝过这条命令") {
		t.Fatalf("appeal after a human rejection: %+v", out)
	}
	out = r.exec(t, "acceptEdits", cmdRisky)
	if res := r.resolve(t, out.GetHumanCard().GetToken(), func(q *aav1.ResolveHumanCardRequest) { q.Cancelled = true }); res.GetResultText() != stoppedText {
		t.Fatalf("cancelled: %+v", res)
	}
}

func TestAppealsAreCountedAndExhausted(t *testing.T) {
	r := newRig(t, Settings{ApprovalModel: "ch_a::judge", MaxCommandAppeals: 1}, jevAbsent)
	r.gw.replies = []string{"DENY\n不行", "DENY\n还是不行"}
	r.exec(t, "acceptEdits", cmdRisky)
	appealArgs := `{"command":"` + cmdRisky + `","justification":"发布流程需要"}`
	out := r.decide(t, context.Background(), "acceptEdits", "vantaloom_exec", appealArgs, "system_exec")
	if !strings.Contains(r.gw.systems[1], "【本次带有申诉】") || out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_REFUSE || strings.Contains(out.GetResultText(), "可申诉") {
		t.Fatalf("appeal: %+v", out)
	}
	out = r.decide(t, context.Background(), "acceptEdits", "vantaloom_exec", appealArgs, "system_exec")
	if !strings.HasPrefix(out.GetResultText(), "[REFUSED] 这条命令的申诉次数已用尽。") {
		t.Fatalf("exhausted: %+v", out)
	}
}

// ── records ─────────────────────────────────────────────────────────────────────

func TestRecordsAreWrittenAndReadableByToolCall(t *testing.T) {
	r := newRig(t, Settings{}, jevScores(false))
	r.exec(t, "auto", cmdRisky)
	r.decide(t, context.Background(), "auto", "vantaloom_write_file", `{"path":"a.go"}`, "workspace_write")
	got, err := r.svc.GetGateRecord(context.Background(), connect.NewRequest(&aav1.GetGateRecordRequest{ConversationId: "conv-1", ToolCallId: "call-" + strings.ReplaceAll(`{"command":"`+cmdRisky+`"}`, " ", "_")}))
	if err != nil || got.Msg.GetRecord().GetGate() != "autoScreened" || got.Msg.GetRecord().GetTotalMs() > 60_000 {
		t.Fatalf("get: %+v %v", got, err)
	}
	r.svc.Close()
	raw, err := os.ReadFile(filepath.Join(r.dir, "auto-approval", "records", "conv-1.jsonl"))
	if err != nil || strings.Count(string(raw), "\n") != 1 || !strings.Contains(string(raw), `"decidedBy":"jev"`) {
		t.Fatalf("on disk (a normal file edit is not recorded): %q %v", raw, err)
	}
	// A fresh process reads it back.
	svc2, err := New(Options{DataDir: r.dir})
	if err != nil {
		t.Fatal(err)
	}
	defer svc2.Close()
	list, _ := svc2.ListGateRecords(context.Background(), connect.NewRequest(&aav1.ListGateRecordsRequest{ConversationId: "conv-1"}))
	if len(list.Msg.GetRecords()) != 1 {
		t.Fatalf("list: %+v", list.Msg)
	}
}

// Legacy: a delete preview that reaches a drive root / home / system folder is high confidence without JEV; its
// factors raise the command and the reflection is told why.
func TestCriticalDeletePreviewReflects(t *testing.T) {
	r := newRig(t, Settings{}, func(*jevv1.ScoreCommandRequest) *jevv1.ScoreCommandResponse {
		return &jevv1.ScoreCommandResponse{
			AbsentReason: "unconfigured", RiskPercent: 25, DangerPercent: 45,
			PreviewText: "What if: Remove Directory \"C:\\\"", PreviewSummary: "会删 1 项", PreviewFactors: []string{"whatif_sensitive_target"}, PreviewCritical: true,
		}
	})
	r.refl.reply = &drv1.ReflectResponse{Verdict: drv1.ReflectVerdict_REFLECT_VERDICT_CANCEL, CancelResultText: "[REJECTED] 危险反思：…"}
	out := r.decide(t, context.Background(), "auto", "vantaloom_exec", `{"command":"Remove-Item -Recurse $d"}`, "system_exec")
	ask := r.refl.asked[0]
	if out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_REJECT || ask.GetWhy() != WhyPreviewCriticalMarker || ask.GetPreview() == "" ||
		!strings.Contains(out.GetRecord().GetReason(), "删除会删 1 项") || out.GetRecord().GetPreviewSummary() != "会删 1 项" {
		t.Fatalf("critical preview: %+v / %+v", out.GetRecord(), ask)
	}
}

// An agent that cannot be asked says why; the fixed sentence beside it must not hide that reason.
func TestReflectionWithoutAConclusionNamesTheRealReason(t *testing.T) {
	r := newRig(t, Settings{}, jevScores(true, "semantic_dangerous_operation"))
	r.refl.reply = &drv1.ReflectResponse{
		Verdict: drv1.ReflectVerdict_REFLECT_VERDICT_UNDECIDED, Failure: "这次调用没有可用的对话上下文", UnsupportedReason: "这个会话此刻没有在运行的智能体",
	}
	out := r.exec(t, "auto", cmdRisky)
	if rec := out.GetRecord(); rec.GetReflectionVerdict() != "undecided: 这个会话此刻没有在运行的智能体" || !strings.Contains(rec.GetReason(), "危险反思没有得出结论（这个会话此刻没有在运行的智能体）") {
		t.Fatalf("record: %+v", rec)
	}
	// Still the window, still approving at zero.
	if out.GetHumanCard().GetTimeoutAction() != "approve" || out.GetHumanCard().GetWaitSeconds() != 30 {
		t.Fatalf("card: %+v", out.GetHumanCard())
	}
}

package service

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"

	aav1 "vantaloom.dev/proto/gen/vantaloom/plugins/auto_approval/v1"
	drv1 "vantaloom.dev/proto/gen/vantaloom/plugins/danger_reflection/v1"
	storagev1 "vantaloom.dev/proto/gen/vantaloom/storage/v1"
)

// L75 phase 2: an external agent's native command tool. acp-host recognises the command (DecideToolCallRequest.command)
// and names the tool as the agent does; the gate judges the command exactly as it judges vantaloom_exec's.
func (r *rig) native(t *testing.T, tool, args, command, callID string) *aav1.DecideToolCallResponse {
	t.Helper()
	res, err := r.svc.DecideToolCall(context.Background(), connect.NewRequest(&aav1.DecideToolCallRequest{
		ConversationId: "conv-ext", ToolCallId: callID, ToolName: tool, ArgumentsJson: args, ModeId: "auto",
		AgentKind: "claude-code", Command: command,
	}))
	if err != nil {
		t.Fatal(err)
	}
	return res.Msg
}

func TestExternalCommandIsJudgedByItsCommandOnEveryRung(t *testing.T) {
	// Read-only: never asks JEV, runs, not worth a record line beyond the command's.
	r := newRig(t, Settings{}, jevScores(false))
	out := r.native(t, "Bash", `{"command":"git status","description":"Show status"}`, "git status", "toolu_1")
	if out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_EXECUTE || out.GetRecord().GetGate() != "none" || len(r.jev.asked) != 0 {
		t.Fatalf("read-only: %+v (jev asked %d)", out.GetRecord(), len(r.jev.asked))
	}
	if out.GetRecord().GetToolName() != "Bash" || out.GetRecord().GetCommand() != "git status" || out.GetRecord().GetAgentKind() != "claude-code" {
		t.Fatalf("record names the agent's tool and the command: %+v", out.GetRecord())
	}

	// Mechanically dangerous: hard refused with the legacy wording (the agent gets it as the call's result).
	out = r.native(t, "exec_command", `{"command":"rm -rf /","cwd":"/w"}`, "rm -rf /", "item_2")
	if out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_REFUSE || out.GetResultText() == "" || out.GetRecord().GetGate() != "hardRefuse" {
		t.Fatalf("dangerous: %+v", out)
	}

	// Risky, JEV below high: runs, decided by JEV.
	out = r.native(t, "run_command", `{"CommandLine":"git push --force origin main","toolAction":"x"}`, cmdRisky, "c3")
	if out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_EXECUTE || out.GetRecord().GetGate() != "autoScreened" || out.GetRecord().GetDecidedBy() != "jev" {
		t.Fatalf("below high: %+v", out.GetRecord())
	}
	if len(r.jev.asked) != 1 || r.jev.asked[0].GetCommand() != cmdRisky {
		t.Fatalf("jev asked with the recognised command: %+v", r.jev.asked)
	}
	// No delete preview for an external agent's command (its shell is not the preview's PowerShell).
	if r.jev.asked[0].GetCwd() != "" {
		t.Fatalf("preview cwd for an external command: %q", r.jev.asked[0].GetCwd())
	}
}

// High confidence from an external agent whose reflection has no conclusion (it cannot reflect, the fork timed out, two
// rounds without a verdict): the guardrail window opens, as in phase 1 (30 s, timeout = run).
func TestExternalHighConfidenceFallsBackToTheWindow(t *testing.T) {
	r := newRig(t, Settings{}, jevScores(true, "semantic_dangerous_operation"))
	r.refl.reply = &drv1.ReflectResponse{Verdict: drv1.ReflectVerdict_REFLECT_VERDICT_UNDECIDED, Failure: "反思调用失败：反思超时（90 秒）", Rounds: 1}
	out := r.native(t, "Bash", `{"command":"git push --force origin main"}`, cmdRisky, "toolu_9")
	if out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_NEEDS_HUMAN || out.GetHumanCard().GetWaitSeconds() != 30 || out.GetHumanCard().GetTimeoutAction() != "approve" {
		t.Fatalf("window: %+v", out)
	}
	if len(r.refl.asked) != 1 || r.refl.asked[0].GetToolCallId() != "toolu_9" || r.refl.asked[0].GetToolName() != "Bash" {
		t.Fatalf("the reflection is asked with the agent's call: %+v", r.refl.asked)
	}
	res := r.resolve(t, out.GetHumanCard().GetToken(), func(q *aav1.ResolveHumanCardRequest) { q.Note = "不许强推" })
	if res.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_REJECT || res.GetResultText() != "[REJECTED] 不许强推" || res.GetRecord().GetReflectionVerdict() != "undecided: 反思调用失败：反思超时（90 秒）" {
		t.Fatalf("user rejects in the window: %+v", res)
	}
}

// L75 phase 3: an external agent that reflects (pi natively, Claude Code / Codex / Antigravity in a fork) settles the
// command like the Vantaloom agent: confirm runs it, cancel rejects it with the legacy self-rejection text; the record
// carries the reflection's milliseconds, rounds (the extra round counts as a retry) and verdict.
func TestExternalReflectionVerdictsAndRecords(t *testing.T) {
	r := newRig(t, Settings{}, jevScores(true, "semantic_dangerous_operation"))
	r.refl.reply = &drv1.ReflectResponse{Verdict: drv1.ReflectVerdict_REFLECT_VERDICT_CONFIRM, Reason: "用户明确要求强推", Rounds: 2, ElapsedMs: 4200}
	out := r.native(t, "Bash", `{"command":"git push --force origin main"}`, cmdRisky, "toolu_1")
	rec := out.GetRecord()
	if out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_EXECUTE || rec.GetGate() != "selfReflection" || rec.GetDecidedBy() != "self" ||
		rec.GetReflectionVerdict() != "confirm" || rec.GetReflectionRounds() != 2 || rec.GetRetryCount() < 1 || rec.GetDecisionNote() != "用户明确要求强推" ||
		rec.GetAgentKind() != "claude-code" {
		t.Fatalf("confirm: %+v", out)
	}
	cancelText := "[REJECTED] 危险反思：这条命令被安全护栏拦下之后，你重新审视了它并判断它有问题，命令没有执行。\n你当时的判断：会覆盖远端历史"
	r.refl.reply = &drv1.ReflectResponse{Verdict: drv1.ReflectVerdict_REFLECT_VERDICT_CANCEL, Reason: "会覆盖远端历史", Rounds: 1, CancelResultText: cancelText}
	out = r.native(t, "Bash", `{"command":"git push --force origin main"}`, cmdRisky, "toolu_2")
	if out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_REJECT || out.GetResultText() != cancelText || out.GetRecord().GetReflectionVerdict() != "cancel" ||
		out.GetRecord().GetOutcome() != "rejected" {
		t.Fatalf("cancel: %+v", out)
	}
	got, err := r.svc.GetGateRecord(context.Background(), connect.NewRequest(&aav1.GetGateRecordRequest{ConversationId: "conv-ext", ToolCallId: "toolu_2"}))
	if err != nil || got.Msg.GetRecord().GetReflectionVerdict() != "cancel" {
		t.Fatalf("record by call id: %+v %v", got, err)
	}
}

func TestWarmGateWarmsJevOnlyForGuardedModes(t *testing.T) {
	r := newRig(t, Settings{}, jevScores(false))
	for _, mode := range []string{"", "unrestricted"} {
		res, err := r.svc.WarmGate(context.Background(), connect.NewRequest(&aav1.WarmGateRequest{ConversationId: "c", ModeId: mode}))
		if err != nil || res.Msg.GetJevWarmed() {
			t.Fatalf("mode %q warmed: %+v %v", mode, res, err)
		}
	}
	for _, mode := range []string{"auto", "acceptEdits"} {
		res, err := r.svc.WarmGate(context.Background(), connect.NewRequest(&aav1.WarmGateRequest{ConversationId: "c", ModeId: mode}))
		if err != nil || !res.Msg.GetJevWarmed() {
			t.Fatalf("mode %q not warmed: %+v %v", mode, res, err)
		}
	}
	if len(r.jev.warmed) != 2 || r.jev.warmed[0].GetConversationId() != "c" {
		t.Fatalf("warm calls: %+v", r.jev.warmed)
	}
}

// A deleted conversation's records go with it; records queued before the deletion do not come back.
func TestDeletedConversationLosesItsRecords(t *testing.T) {
	r := newRig(t, Settings{}, jevScores(false))
	r.native(t, "Bash", `{"command":"`+cmdRisky+`"}`, cmdRisky, "toolu_1")
	r.exec(t, "auto", cmdRisky) // conv-1, kept
	ext := filepath.Join(r.dir, "auto-approval", "records", "conv-ext.jsonl")
	r.svc.ForgetConversation(context.Background(), "conv-ext")
	if _, err := os.Stat(ext); !os.IsNotExist(err) {
		t.Fatalf("records file survived the deletion: %v", err)
	}
	got, _ := r.svc.GetGateRecord(context.Background(), connect.NewRequest(&aav1.GetGateRecordRequest{ConversationId: "conv-ext", ToolCallId: "toolu_1"}))
	if got.Msg.GetRecord() != nil {
		t.Fatalf("record still readable: %+v", got.Msg.GetRecord())
	}
	r.svc.records.removeFile(filepath.Join(r.dir, "nothing")) // the writer drained everything before
	if _, err := os.Stat(filepath.Join(r.dir, "auto-approval", "records", "conv-1.jsonl")); err != nil {
		t.Fatalf("another conversation's records went too: %v", err)
	}
}

// On (re)connect the whole list reconciles: files of conversations not in it go, unless just written.
func TestReconcileDropsRecordsOfConversationsDeletedMeanwhile(t *testing.T) {
	r := newRig(t, Settings{}, jevScores(false))
	r.native(t, "Bash", `{"command":"`+cmdRisky+`"}`, cmdRisky, "toolu_1")
	r.exec(t, "auto", cmdRisky)
	r.svc.records.removeFile(filepath.Join(r.dir, "flush")) // let the writer catch up

	r.svc.DropDeletedConversations(context.Background(), map[string]bool{"conv-1": true})
	ext := filepath.Join(r.dir, "auto-approval", "records", "conv-ext.jsonl")
	if _, err := os.Stat(ext); err != nil {
		t.Fatalf("a file written a moment ago may belong to a conversation created after the list: %v", err)
	}
	r.svc.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	r.svc.DropDeletedConversations(context.Background(), map[string]bool{"conv-1": true})
	if _, err := os.Stat(ext); !os.IsNotExist(err) {
		t.Fatalf("orphan records survived reconcile: %v", err)
	}
	if _, err := os.Stat(filepath.Join(r.dir, "auto-approval", "records", "conv-1.jsonl")); err != nil {
		t.Fatalf("live conversation's records went: %v", err)
	}
}

func TestStorageUsageReportsAndCleansOrphanRecords(t *testing.T) {
	r := newRig(t, Settings{}, jevScores(false))
	r.native(t, "Bash", `{"command":"`+cmdRisky+`"}`, cmdRisky, "toolu_1")
	r.exec(t, "auto", cmdRisky)
	r.svc.records.removeFile(filepath.Join(r.dir, "flush"))
	r.svc.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	u := NewStorageUsage(r.svc)

	rep, err := u.ReportStorageUsage(context.Background(), connect.NewRequest(&storagev1.ReportStorageUsageRequest{
		LiveConversationIds: []string{"conv-1"}, LiveKnown: true,
	}))
	if err != nil {
		t.Fatal(err)
	}
	byConv := map[string]*storagev1.StorageUsageItem{}
	for _, it := range rep.Msg.GetItems() {
		if it.GetCategory() == categoryGateRecords {
			byConv[it.GetConversationId()] = it
		}
	}
	if byConv["conv-1"] == nil || byConv["conv-1"].GetOrphan() || byConv["conv-ext"] == nil || !byConv["conv-ext"].GetOrphan() ||
		len(rep.Msg.GetOwnedTopLevel()) != 1 || rep.Msg.GetOwnedTopLevel()[0] != "auto-approval" {
		t.Fatalf("report: %+v", rep.Msg)
	}
	cl, err := u.CleanStorageOrphans(context.Background(), connect.NewRequest(&storagev1.CleanStorageOrphansRequest{LiveConversationIds: []string{"conv-1"}}))
	if err != nil || cl.Msg.GetRemoved() != 1 {
		t.Fatalf("clean: %+v %v", cl, err)
	}
	if _, err := os.Stat(filepath.Join(r.dir, "auto-approval", "records", "conv-ext.jsonl")); !os.IsNotExist(err) {
		t.Fatalf("orphan still on disk: %v", err)
	}
}

package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"

	aav1 "vantaloom.dev/proto/gen/vantaloom/plugins/auto_approval/v1"
	drv1 "vantaloom.dev/proto/gen/vantaloom/plugins/danger_reflection/v1"
	jevv1 "vantaloom.dev/proto/gen/vantaloom/plugins/jev/v1"
)

type brokenJev struct{ fakeJev }

func (*brokenJev) ScoreCommand(context.Context, *connect.Request[jevv1.ScoreCommandRequest]) (*connect.Response[jevv1.ScoreCommandResponse], error) {
	return nil, connect.NewError(connect.CodeUnavailable, errors.New("connection refused"))
}

// When JEV or the reflection has no answer, the record says which kind of failure it was and what it reported.
func TestRecordSaysWhyNobodyAnswered(t *testing.T) {
	absent := func(reason, failure string) func(*jevv1.ScoreCommandRequest) *jevv1.ScoreCommandResponse {
		return func(*jevv1.ScoreCommandRequest) *jevv1.ScoreCommandResponse {
			return &jevv1.ScoreCommandResponse{AbsentReason: reason, Failure: failure}
		}
	}
	r := newRig(t, Settings{}, absent("error", "HTTP 500 upstream"))
	r.refl.reply = &drv1.ReflectResponse{Verdict: drv1.ReflectVerdict_REFLECT_VERDICT_UNDECIDED, Failure: "反思超时（90 秒）"}
	rec := r.exec(t, "auto", cmdRisky).GetRecord()
	if rec.GetJevAbsentReason() != "error: HTTP 500 upstream" || rec.GetReflectionVerdict() != "undecided: 反思超时（90 秒）" {
		t.Fatalf("record: %+v", rec)
	}
	r = newRig(t, Settings{}, absent("paused", ""))
	r.refl.reply = &drv1.ReflectResponse{Verdict: drv1.ReflectVerdict_REFLECT_VERDICT_CONFIRM}
	if rec := r.exec(t, "auto", cmdRisky).GetRecord(); rec.GetJevAbsentReason() != "paused" {
		t.Fatalf("paused: %+v", rec)
	}
	r.svc.jev, r.svc.reflector = &brokenJev{}, nil
	rec = r.exec(t, "auto", cmdRisky).GetRecord()
	if !strings.HasPrefix(rec.GetJevAbsentReason(), "unavailable: ") || !strings.Contains(rec.GetJevAbsentReason(), "connection refused") ||
		rec.GetReflectionVerdict() != "undecided: 危险反思插件没有在运行" {
		t.Fatalf("plugins gone: %+v", rec)
	}
}

func recordOf(t *testing.T, r *rig, conv, call string) (*aav1.GateRecord, error) {
	t.Helper()
	res, err := r.svc.GetGateRecord(context.Background(), connect.NewRequest(&aav1.GetGateRecordRequest{ConversationId: conv, ToolCallId: call}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetRecord(), nil
}

// Records that cannot be read are an error, not "this call was never reviewed".
func TestUnreadableRecordsAreAnError(t *testing.T) {
	r := newRig(t, Settings{}, jevScores(false))
	if rec, err := recordOf(t, r, "conv-new", "call-1"); rec != nil || err != nil {
		t.Fatalf("no file yet = no record: %+v %v", rec, err)
	}
	dir := filepath.Join(r.dir, "auto-approval", "records")
	good := `{"conversationId":"conv-bad","toolCallId":"call-ok","outcome":"executed"}`
	if err := os.WriteFile(filepath.Join(dir, "conv-bad.jsonl"), []byte(good+"\n{\"conversationId\":\"conv-b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if rec, err := recordOf(t, r, "conv-bad", "call-ok"); err != nil || rec.GetOutcome() != "executed" {
		t.Fatalf("the readable one: %+v %v", rec, err)
	}
	if rec, err := recordOf(t, r, "conv-bad", "call-2"); err == nil {
		t.Fatalf("a damaged line may be this call's: %+v", rec)
	}
	if err := os.Mkdir(filepath.Join(dir, "conv-dir.jsonl"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := recordOf(t, r, "conv-dir", "call-1"); err == nil {
		t.Fatal("an unreadable file was reported as no record")
	}
	if _, err := r.svc.ListGateRecords(context.Background(), connect.NewRequest(&aav1.ListGateRecordsRequest{ConversationId: "conv-dir"})); err == nil {
		t.Fatal("list hid the read failure")
	}
}

// A record that could not be written says so while it can still be read from memory.
func TestARecordThatWasNotSavedSaysSo(t *testing.T) {
	r := newRig(t, Settings{}, jevScores(false))
	if err := os.Mkdir(filepath.Join(r.dir, "auto-approval", "records", "conv-1.jsonl"), 0o755); err != nil {
		t.Fatal(err)
	}
	id := r.exec(t, "auto", cmdRisky).GetRecord().GetToolCallId()
	r.svc.records.removeFile(filepath.Join(r.dir, "flush")) // let the writer catch up
	rec, err := recordOf(t, r, "conv-1", id)
	if err != nil || rec.GetOutcome() != "executed" || !strings.Contains(rec.GetReason(), "没有存下来") {
		t.Fatalf("record: %+v %v", rec, err)
	}
}

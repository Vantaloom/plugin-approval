package service

import (
	"context"
	"strings"
	"testing"

	aav1 "vantaloom.dev/proto/gen/vantaloom/plugins/auto_approval/v1"
	drv1 "vantaloom.dev/proto/gen/vantaloom/plugins/danger_reflection/v1"
)

// A command sent to another machine goes through the same chain as a local one: read-only runs, a system-destructive one
// is refused, the rest is scored by JEV, a high score reflects. The local disk is never probed for it, even when the
// working directory on that machine is spelled like the local workspace.
func TestRemoteCommandsGoThroughTheWholeChain(t *testing.T) {
	ctx := context.Background()
	remote := func(r *rig, mode, command string) *aav1.DecideToolCallResponse {
		return r.decide(t, ctx, mode, "vantaloom_remote_exec", `{"machine":"gpu-1","cwd":"C:/ws","command":"`+command+`"}`, "system_exec")
	}

	r := newRig(t, Settings{}, jevScores(false))
	if out := remote(r, "auto", "git status"); out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_EXECUTE || out.GetRecord().GetSafety() != "safe" {
		t.Fatalf("read-only: %+v", out)
	}
	if out := remote(r, "auto", "rm -rf /"); out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_REFUSE || out.GetRecord().GetGate() != "hardRefuse" {
		t.Fatalf("system-destructive: %+v", out)
	}
	if len(r.jev.asked) != 0 {
		t.Fatalf("jev asked %d times", len(r.jev.asked))
	}
	out := remote(r, "auto", cmdRisky)
	if out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_EXECUTE || out.GetRecord().GetDecidedBy() != "jev" || out.GetRecord().GetCommand() != cmdRisky {
		t.Fatalf("below high: %+v", out)
	}
	if len(r.jev.asked) != 1 || r.jev.asked[0].GetCwd() != "" || len(r.jev.asked[0].GetWorkspaceRoots()) != 0 {
		t.Fatalf("local disk leaked into a remote command: %+v", r.jev.asked)
	}
	if out := remote(r, "acceptEdits", cmdRisky); out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_NEEDS_HUMAN {
		t.Fatalf("approval mode asks: %+v", out)
	}

	high := newRig(t, Settings{}, jevScores(true, "semantic_dangerous_operation"))
	high.refl.reply = &drv1.ReflectResponse{Verdict: drv1.ReflectVerdict_REFLECT_VERDICT_UNDECIDED, Failure: "x"}
	out = remote(high, "auto", cmdRisky)
	if len(high.refl.asked) != 1 || out.GetHumanCard().GetTimeoutAction() != "approve" || out.GetRecord().GetGate() != "dangerWindow" {
		t.Fatalf("high: reflect, then the window: %+v", out)
	}
}

func TestInputToRemoteProcessGoesThroughTheChain(t *testing.T) {
	r := newRig(t, Settings{}, jevScores(false))
	ctx := context.Background()
	out := r.decide(t, ctx, "auto", "vantaloom_remote_process_input", `{"shell_id":"gpu-1::s1","input":"rm -rf /"}`, "system_exec")
	if out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_REFUSE {
		t.Fatalf("system-destructive input: %+v", out)
	}
	out = r.decide(t, ctx, "auto", "vantaloom_remote_process_input", `{"shell_id":"gpu-1::s1","input":"git push --force"}`, "system_exec")
	if len(r.jev.asked) != 1 || out.GetRecord().GetCommand() != "git push --force" || !strings.HasPrefix(out.GetRecord().GetReason(), "远端托管进程：") {
		t.Fatalf("remote input: %+v", out)
	}
}

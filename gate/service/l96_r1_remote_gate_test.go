package service

import (
	"testing"

	"connectrpc.com/connect"
	"context"
	aav1 "vantaloom.dev/proto/gen/vantaloom/plugins/auto_approval/v1"
)

func TestL96R1RemoteCommandSkipsCallerLocalDiskPreviewAndCrossOSCwdOf(t *testing.T) {
	// 1. Cross-OS `cwdOf` joins POSIX and Windows paths cleanly without host filepath corruption.
	if got := cwdOf(`{"cwd":"sub/build"}`, "/workspace/repo"); got != "/workspace/repo/sub/build" {
		t.Fatalf("POSIX relative cwdOf = %q, want /workspace/repo/sub/build", got)
	}
	if got := cwdOf(`{"cwd":"/opt/other"}`, "/workspace/repo"); got != "/opt/other" {
		t.Fatalf("POSIX abs cwdOf = %q, want /opt/other", got)
	}
	if got := cwdOf(`{"cwd":"pkg\\out"}`, `D:\Projects\app`); got != `D:\Projects\app\pkg\out` {
		t.Fatalf("Windows relative cwdOf = %q, want D:\\Projects\\app\\pkg\\out", got)
	}

	// 2. Remote machine commands pass empty Cwd & nil WorkspaceRoots to JEV so caller host's disk is NEVER probed!
	r := newRig(t, Settings{}, jevScores(false))
	cases := []struct {
		name string
		args string
		root string
	}{
		{"explicit machine", `{"machine":"node-gpu-1","command":"rm -rf build"}`, `C:/ws`},
		{"qualified shell_id", `{"shell_id":"node-gpu-1::sh-123","command":"rm -rf build"}`, `C:/ws`},
		{"machine URI cwd", `{"cwd":"machine://node-gpu-1/workspace/repo","command":"rm -rf build"}`, `C:/ws`},
	}
	for _, tc := range cases {
		r.jev.asked = nil
		res, err := r.svc.DecideToolCall(context.Background(), connect.NewRequest(&aav1.DecideToolCallRequest{
			ConversationId: "conv-1",
			ToolCallId:     "tc-rem",
			ToolName:       "vantaloom_exec",
			ArgumentsJson:  tc.args,
			ModeId:         "auto",
			WorkspaceRoot:  tc.root,
			WorkspaceRoots: []string{tc.root},
		}))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if res.Msg.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_EXECUTE {
			t.Fatalf("%s: unexpected outcome %v", tc.name, res.Msg.GetOutcome())
		}
		if len(r.jev.asked) != 1 {
			t.Fatalf("%s: expected 1 JEV call, got %d", tc.name, len(r.jev.asked))
		}
		if r.jev.asked[0].GetCwd() != "" || len(r.jev.asked[0].GetWorkspaceRoots()) != 0 {
			t.Fatalf("%s: remote command leaked local disk preview cwd=%q roots=%v", tc.name, r.jev.asked[0].GetCwd(), r.jev.asked[0].GetWorkspaceRoots())
		}
	}
}

package service

import (
	"strings"
	"testing"

	aav1 "vantaloom.dev/proto/gen/vantaloom/plugins/auto_approval/v1"
	drv1 "vantaloom.dev/proto/gen/vantaloom/plugins/danger_reflection/v1"
)

// Why a reflection had no conclusion is told to the user, not in the words meant for the agent, and without brackets
// inside brackets. A reported error stays as it was.
func TestReflectionWithoutAConclusionIsToldToTheUser(t *testing.T) {
	for failure, want := range map[string][2]string{
		"反思没有给出有效的裁决（你调用了工具，而这一次调用里工具不会被执行）":                                    {"called_tool", "它去调用了工具，没有回答"},
		"反思没有给出有效的裁决（回复是空的）":                                                    {"empty", "它没有回答"},
		"反思没有给出有效的裁决（回复里没有 <DangerDecision> 标签）":                                {"no_verdict", "它回答了，但没有说放行还是取消"},
		"反思没有给出有效的裁决（回复里出现了互相矛盾的多个 <DangerDecision> 标签）":                        {"contradicts", "它前后给了相反的结论"},
		"反思没有给出有效的裁决（<DangerDecision> 标签里不是合法的裁决（action 只能是 confirm 或 cancel））": {"invalid", "它给的结论既不是放行也不是取消"},
		"反思调用失败：HTTP 500: upstream（重试 2 次）":                                     {"HTTP 500: upstream（重试 2 次）", "HTTP 500: upstream（重试 2 次）"},
	} {
		r := newRig(t, Settings{}, jevScores(true, "semantic_dangerous_operation"))
		r.refl.reply = &drv1.ReflectResponse{Verdict: drv1.ReflectVerdict_REFLECT_VERDICT_UNDECIDED, Failure: failure, Rounds: 2}
		out := r.exec(t, "auto", cmdRisky)
		if got := out.GetRecord().GetReflectionVerdict(); got != "undecided: "+want[0] {
			t.Errorf("record: %q, want %q", got, want[0])
		}
		card := out.GetHumanCard().GetReason()
		if !strings.Contains(card, "；危险反思没有结论："+want[1]+"。30 秒内可拒绝") || strings.Contains(card, "你") {
			t.Errorf("card: %q", card)
		}
		// Nothing about the release changed: the window still approves at zero.
		if out.GetOutcome() != aav1.GateOutcome_GATE_OUTCOME_NEEDS_HUMAN || out.GetHumanCard().GetTimeoutAction() != "approve" {
			t.Errorf("window: %+v", out)
		}
	}
}

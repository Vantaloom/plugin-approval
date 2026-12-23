package service

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/approval/gate/mechanical"
	aav1 "vantaloom.dev/proto/gen/vantaloom/plugins/auto_approval/v1"
	drv1 "vantaloom.dev/proto/gen/vantaloom/plugins/danger_reflection/v1"
	"vantaloom.dev/sdk/go/jevrisk"
)

// Why codes for the reflection (the wording belongs to builtin.danger-reflection).
const (
	WhyNoScreenerMarker      = "no-screener"
	WhyPreviewCriticalMarker = "preview-critical"
)

func fillClassification(r *aav1.GateRecord, cls mechanical.Classification) {
	r.Safety = cls.Safety.String()
	r.Reason = cls.Reason
	r.RiskFactors = slices.Clone(cls.RiskFactors)
	r.SemanticSource = cls.SemanticSource
}

// raise folds semantic factors into the classification (scores only raise, never lower).
func raise(cls *mechanical.Classification, factors []string, source string) {
	if len(factors) == 0 {
		return
	}
	if cls.Safety < mechanical.Risky {
		cls.Safety = mechanical.Risky
	}
	cls.RiskFactors = append(cls.RiskFactors, factors...)
	if !strings.Contains(cls.Reason, "语义护栏") {
		if cls.Reason != "" {
			cls.Reason += "；"
		}
		cls.Reason += "语义护栏判定存在风险"
	}
	cls.SemanticSource = source
}

func appendReason(cls *mechanical.Classification, note string) {
	if strings.TrimSpace(cls.Reason) != "" {
		cls.Reason += "；"
	}
	cls.Reason += note
}

func scoresToRecord(scores map[string]float64) []*aav1.GateDomainScore {
	out := []*aav1.GateDomainScore{}
	for _, d := range jevrisk.AllDomains() {
		if p, ok := scores[d.ID]; ok {
			out = append(out, &aav1.GateDomainScore{Domain: d.ID, Probability: p})
		}
	}
	return out
}

// reflect asks the agent to re-think the command. settled = false ⇒ no conclusion: the caller opens the window.
func (g *gateRun) reflect(cls *mechanical.Classification, command, why string, scores map[string]float64, riskThr float64, exempt map[string]bool, preview string) (*aav1.DecideToolCallResponse, bool) {
	s, msg, rec := g.s, g.req, g.rec
	// No conclusion: the reason goes on the card and into the record.
	undecided := func(why string) (*aav1.DecideToolCallResponse, bool) {
		record, card := reflectionWhy(why)
		rec.ReflectionVerdict = withDetail("undecided", record)
		appendReason(cls, "危险反思没有结论："+card)
		return nil, false
	}
	if s.reflector == nil {
		return undecided("危险反思插件没有在运行")
	}
	req := &drv1.ReflectRequest{
		ConversationId: msg.GetConversationId(), ToolCallId: msg.GetToolCallId(), ToolName: msg.GetToolName(),
		ArgumentsJson: msg.GetArgumentsJson(), Command: command, Why: why, RiskThreshold: riskThr,
		ClassificationReason: cls.Reason, RiskFactors: slices.Clone(cls.RiskFactors), Preview: preview,
		RoundTimeoutMs: uint32(g.set.reflectionRoundTimeout().Milliseconds()),
	}
	for _, d := range jevrisk.AllDomains() {
		if p, ok := scores[d.ID]; ok && !exempt[d.ID] {
			req.Scores = append(req.Scores, &drv1.ReflectDomainScore{Domain: d.ID, Probability: p})
		}
	}
	t0 := s.now()
	res, err := s.reflector.Reflect(g.ctx, connect.NewRequest(req))
	rec.ReflectionMs = ms(s.now().Sub(t0))
	if g.ctx.Err() != nil {
		rec.ReflectionVerdict = "stopped"
		return g.finish(aav1.GateOutcome_GATE_OUTCOME_REJECT, stoppedText, "selfReflection", "cancelled", "", *cls, true), true
	}
	if err != nil {
		return undecided(clampRunes(err.Error(), 200))
	}
	r := res.Msg
	rec.ReflectionRounds = r.GetRounds()
	if r.GetRounds() > 1 {
		rec.RetryCount += r.GetRounds() - 1
	}
	switch r.GetVerdict() {
	case drv1.ReflectVerdict_REFLECT_VERDICT_CONFIRM:
		rec.ReflectionVerdict = "confirm"
		return g.finish(aav1.GateOutcome_GATE_OUTCOME_EXECUTE, "", "selfReflection", "self", r.GetReason(), *cls, true), true
	case drv1.ReflectVerdict_REFLECT_VERDICT_CANCEL:
		rec.ReflectionVerdict = "cancel"
		return g.finish(aav1.GateOutcome_GATE_OUTCOME_REJECT, r.GetCancelResultText(), "selfReflection", "self", r.GetReason(), *cls, true), true
	case drv1.ReflectVerdict_REFLECT_VERDICT_STOPPED:
		rec.ReflectionVerdict = "stopped"
		return g.finish(aav1.GateOutcome_GATE_OUTCOME_REJECT, stoppedText, "selfReflection", "cancelled", "", *cls, true), true
	}
	// An agent that cannot be asked says why in unsupported_reason; failure then only carries a fixed sentence.
	return undecided(firstNonEmpty(r.GetUnsupportedReason(), r.GetFailure(), "未说明原因"))
}

// card hands a card to harness and parks the decision until ResolveHumanCard.
func (g *gateRun) card(kind, gate, reason string, wait time.Duration, timeoutAction string, cls mechanical.Classification, args, command string, appeal approvalAppeal) *aav1.DecideToolCallResponse {
	token := fmt.Sprintf("gate-%d-%d", g.s.now().UnixMilli(), g.s.cardSeq.Add(1))
	g.rec.Gate = gate
	fillClassification(g.rec, cls)
	g.s.cardMu.Lock()
	g.s.cards[token] = &pendingCard{
		kind: kind, set: g.set, rec: g.rec, started: g.started, cls: cls,
		tool: g.req.GetToolName(), args: args, command: command, appeal: appeal,
	}
	g.s.cardMu.Unlock()
	return &aav1.DecideToolCallResponse{
		Outcome: aav1.GateOutcome_GATE_OUTCOME_NEEDS_HUMAN,
		HumanCard: &aav1.HumanCard{
			Reason: reason, WaitSeconds: uint32(wait.Seconds()), TimeoutAction: timeoutAction, Token: token,
		},
		Record: g.rec,
	}
}

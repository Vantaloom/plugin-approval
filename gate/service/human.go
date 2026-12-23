package service

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"connectrpc.com/connect"

	commonv1 "vantaloom.dev/proto/gen/vantaloom/common/v1"
	aav1 "vantaloom.dev/proto/gen/vantaloom/plugins/auto_approval/v1"
	convv1 "vantaloom.dev/proto/gen/vantaloom/plugins/conversations/v1"
)

// ResolveHumanCard finishes a decision parked on a harness card: the user's click, the card's own timeout
// (escalation → the binary second pass; window → dangerTimeoutAction), harness's countdown on a plain human card,
// or the run being stopped.
func (s *Service) ResolveHumanCard(ctx context.Context, req *connect.Request[aav1.ResolveHumanCardRequest]) (*connect.Response[aav1.ResolveHumanCardResponse], error) {
	msg := req.Msg
	s.cardMu.Lock()
	card := s.cards[msg.GetToken()]
	delete(s.cards, msg.GetToken())
	s.cardMu.Unlock()
	if card == nil {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("no pending card %q", msg.GetToken()))
	}
	rec := card.rec
	rec.HumanMs += msg.GetWaitedMs()
	conv := rec.GetConversationId()
	note := strings.TrimSpace(msg.GetNote())

	finish := func(outcome aav1.GateOutcome, text, decidedBy, decisionNote string) *connect.Response[aav1.ResolveHumanCardResponse] {
		rec.DecidedBy = decidedBy
		rec.DecisionNote = strings.TrimSpace(decisionNote)
		switch outcome {
		case aav1.GateOutcome_GATE_OUTCOME_EXECUTE:
			rec.Outcome = "executed"
		case aav1.GateOutcome_GATE_OUTCOME_REFUSE:
			rec.Outcome = "refused"
		default:
			rec.Outcome = "rejected"
		}
		rec.TotalMs = ms(s.now().Sub(card.started))
		rec.Retried = rec.GetRetryCount() > 0
		s.records.put(rec)
		return connect.NewResponse(&aav1.ResolveHumanCardResponse{Outcome: outcome, ResultText: text, Record: rec})
	}

	if msg.GetCancelled() {
		return finish(aav1.GateOutcome_GATE_OUTCOME_REJECT, stoppedText, "cancelled", ""), nil
	}
	set := card.set

	if !msg.GetTimedOut() && msg.GetHarnessTimeoutAction() == "" {
		// The user clicked.
		if msg.GetApproved() {
			return finish(aav1.GateOutcome_GATE_OUTCOME_EXECUTE, "", "user", note), nil
		}
		s.appeals.noteHumanRejection(conv, card.command)
		if card.kind == cardWindow {
			feedback := note
			if feedback == "" {
				feedback = "安全护栏窗口：已拒绝"
			}
			return finish(aav1.GateOutcome_GATE_OUTCOME_REJECT, "[REJECTED] "+feedback, "user", note), nil
		}
		return finish(aav1.GateOutcome_GATE_OUTCOME_REJECT, userRejectedText(note), "user", note), nil
	}

	switch card.kind {
	case cardWindow:
		if set.dangerTimeoutRejects() {
			return finish(aav1.GateOutcome_GATE_OUTCOME_REJECT, "[REJECTED] "+dangerWindowTimeoutRejectFeedback, "timeout", dangerWindowTimeoutRejectFeedback), nil
		}
		return finish(aav1.GateOutcome_GATE_OUTCOME_EXECUTE, "", "timeout", dangerWindowTimeoutApproveFeedback), nil

	case cardEscalation:
		t0 := s.now()
		jctx := s.buildJudgeContext(ctx, conv, true)
		ok, reason, _ := s.judgeBinary(ctx, set, card.tool, card.args, card.cls.RiskFactors, card.cls.Reason, jctx, card.appeal)
		rec.JudgeMs += ms(s.now().Sub(t0))
		if ctx.Err() != nil {
			return finish(aav1.GateOutcome_GATE_OUTCOME_REJECT, stoppedText, "cancelled", ""), nil
		}
		if ok {
			return finish(aav1.GateOutcome_GATE_OUTCOME_EXECUTE, "", "ai-binary", firstNonEmpty(reason, autoRetriggerApproveFeedback)), nil
		}
		s.appeals.noteAIVerdict(conv, card.command, "REJECT", autoRetriggerRejectFeedback)
		text := composeJudgeRefusal("[REJECTED] "+autoRetriggerRejectFeedback, "", s.appeals.inviteLine(set, conv, card.command))
		return finish(aav1.GateOutcome_GATE_OUTCOME_REJECT, text, "ai-binary", firstNonEmpty(reason, autoRetriggerRejectFeedback)), nil

	default: // cardHuman: harness's own countdown decided.
		if msg.GetHarnessTimeoutAction() == "approve" {
			return finish(aav1.GateOutcome_GATE_OUTCOME_EXECUTE, "", "timeout", "审批超时，按设置自动同意"), nil
		}
		return finish(aav1.GateOutcome_GATE_OUTCOME_REJECT, timeoutRejectedText, "timeout", ""), nil
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// latestRounds lists the conversation's rounds, newest first.
func (s *Service) latestRounds(ctx context.Context, conversationID string) []*convv1.RoundSummary {
	if s.conversations == nil || strings.TrimSpace(conversationID) == "" {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	res, err := s.conversations.ListRounds(cctx, connect.NewRequest(&convv1.ListRoundsRequest{
		Target:         &commonv1.NodeTarget{NodeId: "local"},
		ConversationId: conversationID,
		Page:           &commonv1.PageRequest{Limit: 200},
	}))
	if err != nil {
		return nil
	}
	rounds := append([]*convv1.RoundSummary(nil), res.Msg.GetRounds()...)
	sort.SliceStable(rounds, func(i, j int) bool { return rounds[i].GetRoundIndex() > rounds[j].GetRoundIndex() })
	return rounds
}

// latestUserText is the user's latest real message (the JEV task), computed only when a layer needs it.
func (s *Service) latestUserText(ctx context.Context, conversationID string) string {
	for _, r := range s.latestRounds(ctx, conversationID) {
		if lead := r.GetLeadEvent(); lead != nil && lead.GetKind() == "user" {
			if t := strings.TrimSpace(lead.GetTitle()); t != "" {
				return t
			}
		}
	}
	return ""
}

// buildJudgeContext: recent human decisions from the records and a digest of the recent conversation, with the
// legacy budgets (first pass 6 decisions / 10 entries × 160 runes / 1600; second pass 14 / 20 × 240 / 3200).
func (s *Service) buildJudgeContext(ctx context.Context, conversationID string, full bool) judgeContext {
	maxDecisions, maxEntries, perEntry, total := 6, 10, 160, 1600
	if full {
		maxDecisions, maxEntries, perEntry, total = 14, 20, 240, 3200
	}
	out := judgeContext{}
	recs, err := s.records.list(conversationID, 0)
	if err != nil {
		log.Printf("[auto-approval] earlier decisions for the approval model: %v", err)
	}
	var lines []string
	for i := len(recs) - 1; i >= 0 && len(lines) < maxDecisions; i-- {
		r := recs[i]
		if r.GetDecidedBy() != "user" {
			continue
		}
		what := firstNonEmpty(r.GetCommand(), r.GetToolName())
		verdict := "放行"
		if r.GetOutcome() != "executed" {
			verdict = "拒绝"
		}
		line := fmt.Sprintf("- %s：%s", verdict, clampRunes(strings.Join(strings.Fields(what), " "), perEntry))
		if n := strings.TrimSpace(r.GetDecisionNote()); n != "" {
			line += "（" + clampRunes(n, perEntry) + "）"
		}
		lines = append(lines, line)
	}
	out.decisions = strings.Join(lines, "\n")

	type entry struct{ label, text string }
	var collected []entry
	used := 0
	add := func(label, text string) bool {
		text = clampRunes(text, perEntry)
		if text == "" {
			return true
		}
		n := len([]rune(text)) + len([]rune(label)) + 4
		if used+n > total && len(collected) > 0 {
			return false
		}
		used += n
		collected = append(collected, entry{label, text})
		return len(collected) < maxEntries
	}
	for _, r := range s.latestRounds(ctx, conversationID) {
		if reply := r.GetFinalReply(); reply != nil {
			if !add("Agent", firstNonEmpty(reply.GetTitle(), reply.GetDetail())) {
				break
			}
		}
		if lead := r.GetLeadEvent(); lead != nil && lead.GetKind() == "user" {
			if !add("用户", lead.GetTitle()) {
				break
			}
		}
	}
	var b strings.Builder
	for i := len(collected) - 1; i >= 0; i-- {
		fmt.Fprintf(&b, "[%s] %s\n", collected[i].label, strings.Join(strings.Fields(collected[i].text), " "))
	}
	out.digest = strings.TrimRight(b.String(), "\n")
	return out
}

var errNoConversation = errors.New("conversation_id is required")

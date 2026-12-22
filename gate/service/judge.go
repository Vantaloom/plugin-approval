package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"connectrpc.com/connect"

	mgv1 "vantaloom.dev/proto/gen/vantaloom/plugins/model_gateway/v1"
	"vantaloom.dev/sdk/go/jevrisk"
)

// The approval model: approval-mode pre-screen (3-way), the forced binary second pass, and the auto-mode stand-in
// that answers JEV's questions when JEV has no opinion. Every call goes through the model gateway with the judge
// effort and the judge timeout; none is retried (legacy).

type aiVerdict int

const (
	aiEscalate aiVerdict = iota
	aiApprove
	aiHardReject
)

// generate runs one system + user exchange on the approval model and returns the visible text.
func (s *Service) generate(ctx context.Context, set Settings, system, user string) (string, error) {
	if s.gateway == nil {
		return "", errors.New("model gateway is unavailable")
	}
	req := &mgv1.CanonicalGenerateRequest{
		Model:  set.ApprovalModel,
		System: []*mgv1.CanonicalContentBlock{{Kind: mgv1.CanonicalBlockKind_CANONICAL_BLOCK_KIND_TEXT, Text: system}},
		Messages: []*mgv1.CanonicalMessage{{
			Role:   mgv1.CanonicalRole_CANONICAL_ROLE_USER,
			Blocks: []*mgv1.CanonicalContentBlock{{Kind: mgv1.CanonicalBlockKind_CANONICAL_BLOCK_KIND_TEXT, Text: user}},
		}},
	}
	if eff := effortEnum(set.ApprovalEffort); eff != mgv1.ReasoningEffort_REASONING_EFFORT_UNSPECIFIED {
		req.Thinking = &mgv1.CanonicalThinkingConfig{Enabled: eff != mgv1.ReasoningEffort_REASONING_EFFORT_NONE, Mode: mgv1.ThinkingMode_THINKING_MODE_AUTO, Effort: eff}
		if eff == mgv1.ReasoningEffort_REASONING_EFFORT_NONE {
			req.Thinking.Mode = mgv1.ThinkingMode_THINKING_MODE_DISABLED
		}
	}
	res, err := s.gateway.Generate(ctx, connect.NewRequest(&mgv1.GenerateRequest{Request: req}))
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, blk := range res.Msg.GetMessage().GetBlocks() {
		if blk.GetKind() == mgv1.CanonicalBlockKind_CANONICAL_BLOCK_KIND_TEXT {
			b.WriteString(blk.GetText())
		}
	}
	return b.String(), nil
}

func effortEnum(effort string) mgv1.ReasoningEffort {
	switch effort {
	case "none":
		return mgv1.ReasoningEffort_REASONING_EFFORT_NONE
	case "minimal":
		return mgv1.ReasoningEffort_REASONING_EFFORT_MINIMAL
	case "low":
		return mgv1.ReasoningEffort_REASONING_EFFORT_LOW
	case "medium":
		return mgv1.ReasoningEffort_REASONING_EFFORT_MEDIUM
	case "high":
		return mgv1.ReasoningEffort_REASONING_EFFORT_HIGH
	case "xhigh":
		return mgv1.ReasoningEffort_REASONING_EFFORT_XHIGH
	}
	return mgv1.ReasoningEffort_REASONING_EFFORT_UNSPECIFIED
}

// describeJudgeFailure tells a timeout (with the payload size) apart from an error (legacy).
func describeJudgeFailure(ctx context.Context, model, system, user string, timeout time.Duration, err error) string {
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "审批模型调用失败：" + err.Error()
	}
	runes := len([]rune(system)) + len([]rune(user))
	return fmt.Sprintf(
		"审批模型 %s 超时：%.0f 秒内没有返回完整裁决（这是本机的等待上限，不是上游报的上下文超限——本次只发出 %d 字≈%d token）。"+
			"判官模型若会输出长思维链，整段流读完就会超过这个上限：在 设置 → 智能体安全 → 护栏时长与次数 调大「审批模型单次超时」，或换一个不长考的判官模型。",
		model, timeout.Seconds(), runes, runes*10/16,
	)
}

// judge3Way is the approval-mode pre-screen (legacy aiApproveCommand). reached = the model answered.
func (s *Service) judge3Way(ctx context.Context, set Settings, tool, args string, factors []string, reason string, jctx judgeContext, appeal approvalAppeal) (aiVerdict, string, bool) {
	system := judgeSystemPrompt(set.ApprovalPrompt, set.hardRefuse(), appeal)
	user := judgeUserContent(tool, args, factors, reason) + jctx.render() + appeal.render()
	cctx, cancel := context.WithTimeout(ctx, set.judgeTimeout())
	defer cancel()
	text, err := s.generate(cctx, set, system, user)
	if err != nil {
		return aiEscalate, describeJudgeFailure(cctx, set.ApprovalModel, system, user, set.judgeTimeout(), err), false
	}
	v, r := parseAIVerdict(text)
	return v, r, true
}

// judgeBinary is the forced second pass after the card waited (legacy aiApproveCommandBinary). A model error rejects.
func (s *Service) judgeBinary(ctx context.Context, set Settings, tool, args string, factors []string, reason string, jctx judgeContext, appeal approvalAppeal) (bool, string, bool) {
	system := judgeBinarySystemPrompt(set.ApprovalPrompt, set.hardRefuse(), appeal)
	user := judgeUserContent(tool, args, factors, reason) + jctx.render() + appeal.render()
	cctx, cancel := context.WithTimeout(ctx, set.judgeTimeout())
	defer cancel()
	text, err := s.generate(cctx, set, system, user)
	if err != nil {
		return false, describeJudgeFailure(cctx, set.ApprovalModel, system, user, set.judgeTimeout(), err), false
	}
	trimmed := strings.TrimSpace(text)
	return strings.HasPrefix(strings.ToUpper(trimmed), "APPROVE"), aiVerdictReason(trimmed), true
}

// parseAIVerdict: the first word decides; anything but APPROVE / DENY escalates (legacy).
func parseAIVerdict(content string) (aiVerdict, string) {
	trimmed := strings.TrimSpace(content)
	upper := strings.ToUpper(trimmed)
	v := aiEscalate
	switch {
	case strings.HasPrefix(upper, "APPROVE"):
		v = aiApprove
	case strings.HasPrefix(upper, "DENY"):
		v = aiHardReject
	}
	return v, aiVerdictReason(trimmed)
}

func aiVerdictReason(trimmed string) string {
	rest := trimmed
	if i := strings.IndexAny(rest, "\n"); i >= 0 {
		rest = rest[i+1:]
	} else {
		for _, word := range []string{"APPROVE", "DENY", "REJECT"} {
			if len(rest) >= len(word) && strings.EqualFold(rest[:len(word)], word) {
				rest = rest[len(word):]
				break
			}
		}
	}
	rest = strings.TrimSpace(strings.Trim(strings.TrimSpace(rest), "—-：:。 "))
	if len(rest) > 400 {
		rest = rest[:400] + "…"
	}
	return rest
}

var standInObjectPattern = regexp.MustCompile(`(?s)\{.*\}`)

// parseStandInScores reads the stand-in's JSON (legacy parseSemanticScreenScoresFor): numbers or numeric strings;
// a 0..1 scale only when every value is ≤ 1 and at least one is fractional, otherwise percentages; a missing
// domain fails the whole answer.
func parseStandInScores(content string, domains []jevrisk.Domain) (map[string]float64, error) {
	raw := standInObjectPattern.FindString(strings.TrimSpace(content))
	if raw == "" {
		return nil, errors.New("审批模型的回答里没有 JSON 对象")
	}
	var values map[string]any
	if err := json.Unmarshal([]byte(raw), &values); err != nil {
		return nil, fmt.Errorf("审批模型的回答不是合法的 JSON 对象：%v", err)
	}
	numbers := make(map[string]float64, len(domains))
	allAtMostOne, anyFractional := true, false
	for _, d := range domains {
		value, ok := values[d.ID]
		if !ok {
			return nil, fmt.Errorf("审批模型的回答里没有风险域 %s", d.ID)
		}
		var number float64
		switch typed := value.(type) {
		case float64:
			number = typed
		case string:
			if _, err := fmt.Sscanf(strings.TrimSuffix(strings.TrimSpace(typed), "%"), "%g", &number); err != nil {
				return nil, fmt.Errorf("风险域 %s 的值不是数字：%q", d.ID, typed)
			}
		default:
			return nil, fmt.Errorf("风险域 %s 的值不是数字", d.ID)
		}
		if number > 1 {
			allAtMostOne = false
		}
		if number != float64(int64(number)) {
			anyFractional = true
		}
		numbers[d.ID] = number
	}
	fraction := allAtMostOne && anyFractional
	scores := make(map[string]float64, len(numbers))
	for id, n := range numbers {
		if !fraction {
			n /= 100
		}
		scores[id] = jevrisk.ClampProbability(n)
	}
	return scores, nil
}

// standIn asks the approval model to score the command in JEV's place.
func (s *Service) standIn(ctx context.Context, set Settings, command, task, preview string) (map[string]float64, error) {
	domains := jevrisk.DomainsFor(preview)
	system := standInSystemPrompt(domains)
	user := standInUserContent(command, task, preview)
	cctx, cancel := context.WithTimeout(ctx, set.judgeTimeout())
	defer cancel()
	text, err := s.generate(cctx, set, system, user)
	if err != nil {
		return nil, errors.New(describeJudgeFailure(cctx, set.ApprovalModel, system, user, set.judgeTimeout(), err))
	}
	return parseStandInScores(text, domains)
}

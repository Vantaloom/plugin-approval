// Package service implements builtin.auto-approval (L75): the command gate behind harness's policy gate in approval
// and auto mode, ported from legacy command_gate.go / command_ladder.go / auto_approval.go / semantic_screen.go.
package service

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"

	"vantaloom.dev/plugins/approval/gate/mechanical"
	aav1 "vantaloom.dev/proto/gen/vantaloom/plugins/auto_approval/v1"
	"vantaloom.dev/proto/gen/vantaloom/plugins/auto_approval/v1/auto_approvalv1connect"
	convv1 "vantaloom.dev/proto/gen/vantaloom/plugins/conversations/v1"
	drv1 "vantaloom.dev/proto/gen/vantaloom/plugins/danger_reflection/v1"
	jevv1 "vantaloom.dev/proto/gen/vantaloom/plugins/jev/v1"
	mgv1 "vantaloom.dev/proto/gen/vantaloom/plugins/model_gateway/v1"
	"vantaloom.dev/sdk/go/config"
	"vantaloom.dev/sdk/go/jevrisk"
	"vantaloom.dev/sdk/go/node"
)

// Jev is builtin.jev's scoring capability (and its connection warm-up).
type Jev interface {
	ScoreCommand(context.Context, *connect.Request[jevv1.ScoreCommandRequest]) (*connect.Response[jevv1.ScoreCommandResponse], error)
	WarmJev(context.Context, *connect.Request[jevv1.WarmJevRequest]) (*connect.Response[jevv1.WarmJevResponse], error)
}

// Reflector is builtin.danger-reflection.
type Reflector interface {
	Reflect(context.Context, *connect.Request[drv1.ReflectRequest]) (*connect.Response[drv1.ReflectResponse], error)
}

// Gateway is the model gateway (the approval model).
type Gateway interface {
	Generate(context.Context, *connect.Request[mgv1.GenerateRequest]) (*connect.Response[mgv1.GenerateResponse], error)
}

// Conversations gives the user's latest instruction and the digest for the judge.
type Conversations interface {
	ListRounds(context.Context, *connect.Request[convv1.ListRoundsRequest]) (*connect.Response[convv1.ListRoundsResponse], error)
}

type Options struct {
	DataDir       string
	Jev           Jev
	Reflector     Reflector
	Gateway       Gateway
	Conversations Conversations
	Now           func() time.Time
}

type Service struct {
	auto_approvalv1connect.UnimplementedAutoApprovalServiceHandler

	settings      *config.Store[Settings]
	jev           Jev
	reflector     Reflector
	gateway       Gateway
	conversations Conversations
	records       *recordStore
	appeals       *appealLedger
	now           func() time.Time

	cardMu  sync.Mutex
	cards   map[string]*pendingCard
	cardSeq atomic.Uint64
}

func New(opts Options) (*Service, error) {
	store, err := config.LoadStore(filepath.Join(opts.DataDir, "auto-approval", "settings.json"), DefaultSettings)
	if err != nil {
		return nil, err
	}
	records, err := openRecordStore(filepath.Join(opts.DataDir, "auto-approval", "records"))
	if err != nil {
		return nil, err
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Service{
		settings: store, jev: opts.Jev, reflector: opts.Reflector, gateway: opts.Gateway, conversations: opts.Conversations,
		records: records, appeals: newAppealLedger(), now: now, cards: map[string]*pendingCard{},
	}, nil
}

// Close flushes the records.
func (s *Service) Close() { s.records.close() }

// Card kinds.
const (
	cardHuman      = "human"
	cardEscalation = "escalation"
	cardWindow     = "window"
)

// pendingCard is a card harness shows on our behalf; ResolveHumanCard finishes the decision.
type pendingCard struct {
	kind    string
	set     Settings
	rec     *aav1.GateRecord
	started time.Time
	cls     mechanical.Classification
	tool    string
	args    string
	command string
	appeal  approvalAppeal
}

// gateRun is one decision in progress.
type gateRun struct {
	s       *Service
	ctx     context.Context
	req     *aav1.DecideToolCallRequest
	set     Settings
	started time.Time
	rec     *aav1.GateRecord

	taskLoaded bool
	task       string
}

func (g *gateRun) latestTask() string {
	if !g.taskLoaded {
		g.taskLoaded = true
		g.task = g.s.latestUserText(g.ctx, g.req.GetConversationId())
	}
	return g.task
}

// withDetail is how a record says why somebody had no answer: a code, then what was reported ("error: HTTP 500").
func withDetail(code, detail string) string {
	if detail = clampRunes(strings.Join(strings.Fields(detail), " "), 300); detail == "" {
		return code
	}
	return code + ": " + detail
}

func ms(d time.Duration) uint32 {
	if d < 0 {
		return 0
	}
	return uint32(d.Milliseconds())
}

// finish completes the record and builds the response.
func (g *gateRun) finish(outcome aav1.GateOutcome, resultText, gate, decidedBy, note string, cls mechanical.Classification, record bool) *aav1.DecideToolCallResponse {
	r := g.rec
	r.Gate = gate
	r.DecidedBy = decidedBy
	r.DecisionNote = strings.TrimSpace(note)
	fillClassification(r, cls)
	switch outcome {
	case aav1.GateOutcome_GATE_OUTCOME_EXECUTE:
		r.Outcome = "executed"
	case aav1.GateOutcome_GATE_OUTCOME_REFUSE:
		r.Outcome = "refused"
	default:
		r.Outcome = "rejected"
	}
	r.TotalMs = ms(g.s.now().Sub(g.started))
	r.Retried = r.GetRetryCount() > 0
	if record {
		g.s.records.put(r)
	}
	return &aav1.DecideToolCallResponse{Outcome: outcome, ResultText: resultText, Record: r}
}

// isRemoteCommandTarget reports whether a command tool call targets a remote machine (by explicit `machine`,
// `<machine>::<shell_id>`, or `machine://` URI), in which case local-disk delete preview MUST NOT run against
// the caller host's filesystem (`H-12`).
func isRemoteCommandTarget(arguments, root string, roots []string) bool {
	var raw map[string]any
	_ = json.Unmarshal([]byte(arguments), &raw)
	var cwdVals []string
	for k, v := range raw {
		str, ok := v.(string)
		if !ok {
			continue
		}
		trimmed := strings.TrimSpace(str)
		switch {
		case strings.EqualFold(k, "machine"):
			if trimmed != "" && !strings.EqualFold(trimmed, "local") {
				return true
			}
		case strings.EqualFold(k, "shell_id"):
			if prefix, _, hasSep := strings.Cut(trimmed, "::"); hasSep {
				p := strings.TrimSpace(prefix)
				if p != "" && !strings.EqualFold(p, "local") {
					return true
				}
			}
		case strings.EqualFold(k, "cwd") || strings.EqualFold(k, "workdir"):
			cwdVals = append(cwdVals, trimmed)
		}
	}
	for _, candidate := range append(append(cwdVals, root), roots...) {
		t := strings.TrimSpace(candidate)
		if strings.HasPrefix(strings.ToLower(t), "machine://") {
			return true
		}
	}
	return false
}

// previewCwd: the delete preview runs only for local command tools; remote machine commands get `""` so local disk
// is never probed (`H-12`).
func previewCwd(tool, arguments, root string, roots []string) (string, []string) {
	if tool != "vantaloom_exec" && tool != "vantaloom_shell" {
		return "", nil
	}
	if isRemoteCommandTarget(arguments, root, roots) {
		return "", nil
	}
	return cwdOf(arguments, root), roots
}

// cwdOf resolves the command's working directory across Windows and POSIX path syntaxes.
func cwdOf(arguments, root string) string {
	var p struct {
		Cwd string `json:"cwd"`
	}
	_ = json.Unmarshal([]byte(arguments), &p)
	cwd := strings.TrimSpace(p.Cwd)
	root = strings.TrimSpace(root)
	switch {
	case cwd == "":
		return root
	case node.IsAbsAnyOS(cwd) || root == "":
		return node.CleanPathAnyOS(cwd)
	default:
		return node.JoinPathAnyOS(root, cwd)
	}
}

// DecideToolCall runs the gate for one tool call (legacy runToolPermissionGate, minus what harness already did:
// user policy rules, read-only tools, unrestricted mode, the approval whitelist, grants).
func (s *Service) DecideToolCall(ctx context.Context, req *connect.Request[aav1.DecideToolCallRequest]) (*connect.Response[aav1.DecideToolCallResponse], error) {
	msg := req.Msg
	if strings.TrimSpace(msg.GetConversationId()) == "" || strings.TrimSpace(msg.GetToolName()) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("conversation_id and tool_name are required"))
	}
	set, _ := s.settings.Get()
	mode := mechanical.NormalizeMode(msg.GetModeId())
	if mode == mechanical.ModeUnrestricted {
		return connect.NewResponse(&aav1.DecideToolCallResponse{Outcome: aav1.GateOutcome_GATE_OUTCOME_EXECUTE}), nil
	}
	g := &gateRun{
		s: s, ctx: ctx, req: msg, set: set, started: s.now(),
		rec: &aav1.GateRecord{
			ConversationId: msg.GetConversationId(), ToolCallId: msg.GetToolCallId(), ToolName: msg.GetToolName(),
			ModeId: mode, AgentKind: msg.GetAgentKind(), CreatedAtUnixMs: s.now().UnixMilli(),
		},
	}
	return connect.NewResponse(g.run(mode)), nil
}

func (g *gateRun) run(mode string) *aav1.DecideToolCallResponse {
	s, set, msg, rec := g.s, g.set, g.req, g.rec
	args := msg.GetArgumentsJson()
	cls := mechanical.ClassifyToolCall(msg.GetToolName(), args, msg.GetRiskLevel(), set.policy())
	command, isCommand := mechanical.CommandText(msg.GetToolName(), args)
	// An external agent's native command tool (Bash, exec_command, run_command…): acp-host already recognised the command
	// (L75 phase 2); the same command is judged the same whatever tool carries it.
	if c := strings.TrimSpace(msg.GetCommand()); c != "" {
		command, isCommand = c, true
		cls = mechanical.ClassifyCommand(c, set.policy())
	}
	rec.Command = command
	stopped := func(gate string) *aav1.DecideToolCallResponse {
		return g.finish(aav1.GateOutcome_GATE_OUTCOME_REJECT, stoppedText, gate, "cancelled", "", cls, true)
	}

	// The semantic guardrail (JEV, with the delete preview) for command-bearing calls the mechanical class leaves at
	// Normal / Risky: read-only and mechanically dangerous ones are never asked.
	var scores map[string]float64
	semanticHigh, semanticAnswered, previewCritical := false, false, false
	previewText := ""
	riskThr := float64(jevrisk.DefaultRiskPercent) / 100
	dangerThr := float64(jevrisk.DefaultDangerPercent) / 100
	var exempt map[string]bool
	if isCommand && (cls.Safety == mechanical.Normal || cls.Safety == mechanical.Risky) {
		if s.jev == nil {
			rec.JevAbsentReason = "unavailable"
		} else {
			t0 := s.now()
			pCwd, pRoots := previewCwd(msg.GetToolName(), args, msg.GetWorkspaceRoot(), msg.GetWorkspaceRoots())
			res, err := s.jev.ScoreCommand(g.ctx, connect.NewRequest(&jevv1.ScoreCommandRequest{
				ConversationId: msg.GetConversationId(), Command: command, Task: g.latestTask(),
				Cwd: pCwd, WorkspaceRoots: pRoots,
			}))
			rec.JevMs = ms(s.now().Sub(t0))
			if g.ctx.Err() != nil {
				return stopped("none")
			}
			if err != nil {
				rec.JevAbsentReason = withDetail("unavailable", err.Error())
			} else {
				r := res.Msg
				riskThr, dangerThr = float64(r.GetRiskPercent())/100, float64(r.GetDangerPercent())/100
				if len(r.GetExemptDomains()) > 0 {
					exempt = map[string]bool{}
					for _, d := range r.GetExemptDomains() {
						exempt[d] = true
					}
				}
				if r.GetPreviewText() != "" {
					previewText = r.GetPreviewText()
					rec.PreviewSummary = r.GetPreviewSummary()
					if len(r.GetPreviewFactors()) > 0 {
						if cls.Safety < mechanical.Risky {
							cls.Safety = mechanical.Risky
						}
						cls.RiskFactors = append(cls.RiskFactors, r.GetPreviewFactors()...)
					}
					if sum := strings.TrimSpace(r.GetPreviewSummary()); sum != "" {
						appendReason(&cls, "删除"+sum)
					}
					previewCritical = r.GetPreviewCritical()
				}
				rec.RetryCount += r.GetRetryCount()
				if r.GetAnswered() {
					scores = map[string]float64{}
					for _, sc := range r.GetScores() {
						scores[sc.GetDomain()] = sc.GetProbability()
					}
					semanticAnswered = true
					semanticHigh = r.GetHigh()
					raise(&cls, r.GetRaisedFactors(), "jev")
					cls.SemanticSource = "jev"
				} else {
					rec.JevAbsentReason = withDetail(r.GetAbsentReason(), r.GetFailure())
				}
			}
		}
	}
	jevHigh := semanticHigh
	if previewCritical {
		semanticHigh = true
	}

	// Appeals: a re-issued command with a justification (approval-model refusals only).
	var appeal approvalAppeal
	if isCommand {
		if j := commandJustification(args); j != "" {
			status, built := s.appeals.evaluate(set, msg.GetConversationId(), command, j)
			if content := appealBlockedContent(status); content != "" {
				return g.finish(aav1.GateOutcome_GATE_OUTCOME_REFUSE, content, "appeal", "mechanical", "", cls, true)
			}
			appeal = built
		}
	}

	in := gateInput{
		Mode: mode, Classification: cls, SemanticHigh: semanticHigh, SemanticAnswered: semanticAnswered,
		HasApprovalModel: set.ApprovalModel != "", SelfReflection: set.selfReflection(),
		DisablePrefilter: set.DisableAcceptEditsPrefilter,
	}
	plan := planGate(in)

	if plan.Step == stepSemanticScreen {
		subject := command
		if !isCommand {
			subject = strings.TrimSpace(args) // legacy: a non-command call is scored by its raw arguments
		}
		t0 := s.now()
		sc, err := s.standIn(g.ctx, set, subject, g.latestTask(), previewText)
		rec.JudgeMs += ms(s.now().Sub(t0))
		rec.FellBackToLlm = true
		if g.ctx.Err() != nil {
			return stopped(plan.Ledger)
		}
		answered, high := false, false
		if err != nil {
			appendReason(&cls, "审批模型代替 jev 打分没有给出结论（"+clampRunes(err.Error(), 200)+"）")
		} else {
			answered = true
			scores = sc
			v := jevrisk.Fold(sc, riskThr, dangerThr, exempt)
			raise(&cls, v.Raised, "approvalModel")
			cls.SemanticSource = "approvalModel"
			high = v.High
			jevHigh = high
		}
		in.Classification = cls
		in.SemanticAnswered, in.SemanticHigh, in.ScreenAttempted = answered, high, true
		plan = planGate(in)
	}
	semanticHigh = in.SemanticHigh
	rec.SemanticHigh = semanticHigh
	rec.Scores = scoresToRecord(scores)

	step := plan.Step
	if step == stepSelfReflection {
		why := ""
		switch {
		case jevHigh:
		case previewCritical:
			why = WhyPreviewCriticalMarker
		default:
			why = WhyNoScreenerMarker
		}
		if resp, settled := g.reflect(&cls, command, why, scores, riskThr, exempt, previewText); settled {
			return resp
		}
		step = stepDangerWindow
	}

	switch step {
	case stepExecute:
		decidedBy := "mechanical"
		if plan.Ledger == "autoScreened" {
			decidedBy = cls.SemanticSource
		}
		record := plan.Ledger != "none" || isCommand
		return g.finish(aav1.GateOutcome_GATE_OUTCOME_EXECUTE, "", plan.Ledger, decidedBy, "", cls, record)

	case stepHardRefuse:
		return g.finish(aav1.GateOutcome_GATE_OUTCOME_REFUSE, hardRefuseText(cls.Reason), plan.Ledger, "mechanical", "", cls, true)

	case stepAIJudge:
		t0 := s.now()
		jctx := s.buildJudgeContext(g.ctx, msg.GetConversationId(), false)
		verdict, reason, reached := s.judge3Way(g.ctx, set, msg.GetToolName(), args, cls.RiskFactors, cls.Reason, jctx, appeal)
		rec.JudgeMs += ms(s.now().Sub(t0))
		if g.ctx.Err() != nil {
			return stopped(plan.Ledger)
		}
		switch verdict {
		case aiApprove:
			return g.finish(aav1.GateOutcome_GATE_OUTCOME_EXECUTE, "", plan.Ledger, "ai", reason, cls, true)
		case aiHardReject:
			s.appeals.noteAIVerdict(msg.GetConversationId(), command, "DENY", reason)
			text := composeJudgeRefusal("[REFUSED] 审批模型直接拒绝了此命令", reason, s.appeals.inviteLine(set, msg.GetConversationId(), command))
			return g.finish(aav1.GateOutcome_GATE_OUTCOME_REFUSE, text, plan.Ledger, "ai", reason, cls, true)
		}
		wait := set.autoHumanWait()
		return g.card(cardEscalation, plan.Ledger, approvalCardReason(!reached, int(wait.Seconds()), reason), wait, "ai", cls, args, command, appeal)

	case stepDangerWindow:
		wait := set.dangerWindow()
		action := "approve"
		if set.dangerTimeoutRejects() {
			action = "reject"
		}
		return g.card(cardWindow, "dangerWindow", dangerWindowReason(cls.Reason, int(wait.Seconds()), set.dangerTimeoutRejects()), wait, action, cls, args, command, appeal)

	default: // stepHumanGate
		return g.card(cardHuman, plan.Ledger, cls.Reason, 0, "", cls, args, command, appeal)
	}
}

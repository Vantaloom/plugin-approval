// Package service implements builtin.jev (L75): the JEV semantic guardrail, ported from legacy
// semantic_guardrail.go.
//
// What it is: a second opinion next to the mechanical classifier. A command and the user's latest instruction go to
// JEV; each risk domain comes back as a 0..1 probability. Any domain at or above the risk threshold raises the
// command to "risky" (a semantic_<domain> factor); the top domain at or above the high-confidence threshold makes
// auto mode stop and hand the command to danger reflection.
//
// Failure posture — absence, not blocking (legacy, deliberately): not configured / switched off / paused / timed
// out / an error / an answer missing a domain ⇒ this layer has no opinion on this command and the caller goes on
// with the mechanical class alone. Treating "could not reach JEV" as "high" would turn one network blip into a
// review of every command. Absence is not silent: failures and the last error are on the status endpoint, and
// three failures in a row pause the layer for a minute (the breaker) so a dead channel does not cost every command
// a timeout. A cancelled caller (the run was stopped) is not a failure.
package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"

	jevv1 "vantaloom.dev/proto/gen/vantaloom/plugins/jev/v1"
	"vantaloom.dev/proto/gen/vantaloom/plugins/jev/v1/jevv1connect"
	mgv1 "vantaloom.dev/proto/gen/vantaloom/plugins/model_gateway/v1"
	"vantaloom.dev/sdk/go/config"
	"vantaloom.dev/sdk/go/jevrisk"
)

const (
	breakerThreshold = 3
	breakerCooldown  = time.Minute
	// channelCacheTTL: the gateway's channel table is read at most this often (status polls and every scored
	// command share it; it is a local RPC, never the network).
	channelCacheTTL = 10 * time.Second
	// dialectSystemOne is the model gateway's jev protocol (standalone repo plugin-llm-systemone).
	dialectSystemOne = "typesafe-systemone"
)

// Gateway is what this plugin needs from the model gateway.
type Gateway interface {
	ListModelChannels(context.Context, *connect.Request[mgv1.ListModelChannelsRequest]) (*connect.Response[mgv1.ListModelChannelsResponse], error)
	EvaluateSystemOne(context.Context, *connect.Request[mgv1.EvaluateSystemOneRequest]) (*connect.Response[mgv1.EvaluateSystemOneResponse], error)
	WarmUpstream(context.Context, *connect.Request[mgv1.WarmUpstreamRequest]) (*connect.Response[mgv1.WarmUpstreamResponse], error)
}

// Options wires a Service.
type Options struct {
	DataDir string
	Gateway Gateway
	// Preview runs the Windows delete preview; nil = never.
	Preview DeletePreviewer
	Now     func() time.Time
}

// Service implements JevService.
type Service struct {
	jevv1connect.UnimplementedJevServiceHandler

	rollback rollbackScorer
	gateway  Gateway
	preview  DeletePreviewer
	now      func() time.Time
	settings *config.Store[Settings]

	mu                  sync.Mutex
	stats               stats
	consecutiveFailures int
	pausedUntil         time.Time
	lastLoggedAt        time.Time

	// warm_connection.go: when JEV was last wanted / last carried a request, and whether a warm-up is on its way.
	warmMu        sync.Mutex
	lastDemand    time.Time
	lastRoundTrip time.Time
	warming       bool
	lastWarmLog   time.Time

	chMu      sync.Mutex
	chAt      time.Time
	chList    []*mgv1.ModelChannel
	chListErr error
}

func New(opts Options) (*Service, error) {
	if opts.Gateway == nil {
		return nil, errors.New("jev: model gateway client is required")
	}
	store, err := config.LoadStore(filepath.Join(opts.DataDir, "jev", "settings.json"), DefaultSettings)
	if err != nil {
		return nil, err
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Service{gateway: opts.Gateway, preview: opts.Preview, now: now, settings: store}, nil
}

// stats are the process-wide counters (legacy semanticGuardrailStats); a restart clears them.
type stats struct {
	asked, failed, raised, high, skipped uint64
	lastLatencyMs                        uint32
	lastAskedAt, lastErrorAt             int64
	lastError                            string
}

// channelState is whether the picked channel can be asked, and why not.
type channelState struct {
	reason string // "" = usable
	name   string
	model  string
}

func (s *Service) channels(ctx context.Context) ([]*mgv1.ModelChannel, error) {
	s.chMu.Lock()
	defer s.chMu.Unlock()
	if !s.chAt.IsZero() && s.now().Sub(s.chAt) < channelCacheTTL {
		return s.chList, s.chListErr
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	res, err := s.gateway.ListModelChannels(cctx, connect.NewRequest(&mgv1.ListModelChannelsRequest{}))
	s.chAt = s.now()
	if err != nil {
		s.chList, s.chListErr = nil, err
		return nil, err
	}
	s.chList, s.chListErr = res.Msg.GetChannels(), nil
	return s.chList, nil
}

// invalidateChannels drops the cached channel table (settings changed: show the new channel's state at once).
func (s *Service) invalidateChannels() {
	s.chMu.Lock()
	s.chAt = time.Time{}
	s.chMu.Unlock()
}

func (s *Service) resolveChannel(ctx context.Context, channelModel string) channelState {
	channelModel = strings.TrimSpace(channelModel)
	if channelModel == "" {
		return channelState{reason: "channel_unset"}
	}
	chID, modelID, _ := strings.Cut(channelModel, "::")
	st := channelState{model: modelID}
	list, err := s.channels(ctx)
	if err != nil {
		st.reason = "gateway_unavailable"
		return st
	}
	for _, ch := range list {
		if ch.GetChannelId() != chID || ch.GetDialectId() != dialectSystemOne {
			continue
		}
		st.name = ch.GetName()
		switch {
		case !ch.GetEnabled():
			st.reason = "channel_disabled"
		case !ch.GetHasApiKey():
			st.reason = "no_api_key"
		default:
			st.reason = "model_missing"
			for _, m := range ch.GetUsableModels() {
				if m.GetModelId() == modelID {
					st.reason = ""
					break
				}
			}
		}
		return st
	}
	st.reason = "channel_missing"
	return st
}

// admit is the breaker: false while paused (counted as skipped); after the pause one request goes through.
func (s *Service) admit() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pausedUntil.IsZero() {
		return true
	}
	if s.now().Before(s.pausedUntil) {
		s.stats.skipped++
		return false
	}
	s.pausedUntil = time.Time{}
	return true
}

func (s *Service) record(elapsed time.Duration, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.stats.asked++
	s.stats.lastLatencyMs = uint32(elapsed.Milliseconds())
	s.stats.lastAskedAt = now.UnixMilli()
	if err == nil {
		s.consecutiveFailures = 0
		return
	}
	s.stats.failed++
	s.stats.lastError = err.Error()
	s.stats.lastErrorAt = now.UnixMilli()
	s.consecutiveFailures++
	paused := false
	if s.consecutiveFailures >= breakerThreshold {
		s.pausedUntil = now.Add(breakerCooldown)
		paused = true
	}
	if paused || now.Sub(s.lastLoggedAt) >= time.Minute {
		s.lastLoggedAt = now
		if paused {
			log.Printf("[jev] %d failures in a row; paused for %s (commands go by the mechanical class meanwhile): %v", s.consecutiveFailures, breakerCooldown, err)
		} else {
			log.Printf("[jev] no usable answer this time; this command goes by the mechanical class: %v", err)
		}
	}
}

func (s *Service) noteVerdict(raised, high bool) {
	if !raised && !high {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if raised {
		s.stats.raised++
	}
	if high {
		s.stats.high++
	}
}

func (s *Service) snapshot() (*jevv1.JevStats, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stats
	var paused int64
	if !s.pausedUntil.IsZero() && s.now().Before(s.pausedUntil) {
		paused = s.pausedUntil.UnixMilli()
	}
	return &jevv1.JevStats{
		Asked: st.asked, Failed: st.failed, Raised: st.raised, High: st.high, Skipped: st.skipped,
		LastLatencyMs: st.lastLatencyMs, LastAskedAtUnixMs: st.lastAskedAt,
		LastError: st.lastError, LastErrorAtUnixMs: st.lastErrorAt,
	}, paused
}

// scoreResult is one asking of JEV.
type scoreResult struct {
	answered     bool
	absentReason string
	failure      string
	scores       map[string]float64
	verdict      jevrisk.Verdict
	latency      time.Duration
	retries      uint32
}

// ask sends one command to JEV. throwaway = the test bench: the switch, the stats and the breaker do not apply.
func (s *Service) ask(ctx context.Context, set Settings, command, task, preview string, throwaway bool) scoreResult {
	if strings.TrimSpace(command) == "" {
		return scoreResult{absentReason: "error", failure: "empty command"}
	}
	if !throwaway && set.Disabled {
		return scoreResult{absentReason: "disabled"}
	}
	if ch := s.resolveChannel(ctx, set.ChannelModel); ch.reason != "" {
		return scoreResult{absentReason: "unconfigured", failure: ch.reason}
	}
	if !throwaway && !s.admit() {
		return scoreResult{absentReason: "paused"}
	}

	state := jevrisk.BuildState(command, task, preview)
	stateJSON, err := json.Marshal(state)
	if err != nil {
		return scoreResult{absentReason: "error", failure: err.Error()}
	}
	domains := jevrisk.DomainsFor(preview)
	questions := make(map[string]*mgv1.SystemOneQuestion, len(domains))
	for _, d := range domains {
		inst, _ := json.Marshal(d.Question)
		questions[d.ID] = &mgv1.SystemOneQuestion{
			Type:             mgv1.SystemOneQuestionType_SYSTEM_ONE_QUESTION_TYPE_NOUL,
			InstructionsJson: string(inst),
		}
	}
	timeout := time.Duration(jevrisk.EffectiveTimeoutMs(set.TimeoutMs)) * time.Millisecond
	askCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	started := s.now()
	res, err := s.gateway.EvaluateSystemOne(askCtx, connect.NewRequest(&mgv1.EvaluateSystemOneRequest{
		TimeoutMs: uint32(timeout.Milliseconds()),
		Payload: &mgv1.SystemOneEvalPayload{
			Model:     set.ChannelModel,
			StateJson: string(stateJSON),
			Questions: questions,
		},
	}))
	elapsed := s.now().Sub(started)
	out := scoreResult{latency: elapsed}
	reached := err == nil
	if err == nil {
		out.retries = res.Msg.GetFailoverAttempt()
		out.scores, err = parseScores(res.Msg.GetAnswers(), domains)
	}
	if err != nil && ctx.Err() != nil {
		// The run was stopped: not this layer's failure.
		return scoreResult{absentReason: "cancelled", latency: elapsed}
	}
	if !throwaway {
		s.record(elapsed, err)
		s.noteDemand()
	}
	if reached {
		// The connection carried a request: it is warm (warm_connection.go).
		s.noteRoundTrip()
	}
	if err != nil {
		out.absentReason = "error"
		if errors.Is(askCtx.Err(), context.DeadlineExceeded) {
			out.absentReason = "timeout"
		}
		out.failure = err.Error()
		return out
	}
	out.answered = true
	out.verdict = jevrisk.Fold(out.scores, set.riskThreshold(), set.dangerThreshold(), set.exemptSet())
	if !throwaway {
		s.noteVerdict(len(out.verdict.Raised) > 0, out.verdict.High)
	}
	return out
}

// parseScores reads one noul answer per asked domain. A missing domain fails the whole answer: five domains do not
// stand in for six.
func parseScores(answers map[string]*mgv1.SystemOneAnswer, domains []jevrisk.Domain) (map[string]float64, error) {
	scores := make(map[string]float64, len(domains))
	for _, d := range domains {
		a := answers[d.ID]
		if a == nil || (a.GetType() != mgv1.SystemOneQuestionType_SYSTEM_ONE_QUESTION_TYPE_NOUL && a.GetType() != mgv1.SystemOneQuestionType_SYSTEM_ONE_QUESTION_TYPE_UNSPECIFIED) {
			return nil, fmt.Errorf("jev 的回包里没有风险域 %s 的可用答案", d.ID)
		}
		scores[d.ID] = jevrisk.ClampProbability(a.GetNoul())
	}
	return scores, nil
}

func scoresToProto(scores map[string]float64) []*jevv1.JevDomainScore {
	out := make([]*jevv1.JevDomainScore, 0, len(scores))
	for _, d := range jevrisk.AllDomains() {
		if p, ok := scores[d.ID]; ok {
			out = append(out, &jevv1.JevDomainScore{Domain: d.ID, Probability: p})
		}
	}
	return out
}

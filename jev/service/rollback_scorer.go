package service

import (
	"connectrpc.com/connect"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"
	jev "vantaloom.dev/proto/gen/vantaloom/plugins/jev/v1"
	mg "vantaloom.dev/proto/gen/vantaloom/plugins/model_gateway/v1"
)

// One background call at a time, independent of the foreground guardrail's
// circuit breaker. The limit is learned separately per channel/model.
type rollbackScorer struct {
	gate     sync.Mutex
	limits   map[string]int
	next     time.Time
	blocked  time.Time
	failures int
}

func (s *Service) ScoreRollbackCandidates(ctx context.Context, req *connect.Request[jev.ScoreRollbackCandidatesRequest]) (*connect.Response[jev.ScoreRollbackCandidatesResponse], error) {
	out := &jev.ScoreRollbackCandidatesResponse{}
	result := func(reason string) (*connect.Response[jev.ScoreRollbackCandidatesResponse], error) {
		out.UnavailableReason = reason
		return connect.NewResponse(out), nil
	}
	input := req.Msg.Candidates
	if len(input) == 0 {
		return result("")
	}
	if len(input) > 256 {
		return result("too_many")
	}
	cfg, _ := s.settings.Get()
	if cfg.Disabled || cfg.DisableRollbackScores || cfg.ChannelModel == "" {
		return result("disabled")
	}
	g := &s.rollback
	if !g.gate.TryLock() {
		return result("busy")
	}
	defer g.gate.Unlock()
	if g.blocked.After(time.Now()) {
		return result("paused")
	}
	if ch := s.resolveChannel(ctx, cfg.ChannelModel); ch.reason != "" {
		return result(ch.reason)
	}
	if g.limits == nil {
		g.limits = map[string]int{}
	}
	limit := g.limits[cfg.ChannelModel]
	configured := int(cfg.RollbackBatch)
	if configured == 0 {
		configured = 24
	}
	if limit < 1 || limit > configured {
		limit = configured
	}
	interval := cfg.RollbackIntervalMs
	if interval == 0 {
		interval = 250
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	remaining := input
	requests := 0
	for len(remaining) > 0 && requests < 32 {
		n := min(limit, len(remaining))
		batch := remaining[:n]
		if d := time.Until(g.next); d > 0 {
			select {
			case <-time.After(d):
			case <-ctx.Done():
				return result("timeout")
			}
		}
		g.next = time.Now().Add(time.Duration(interval) * time.Millisecond)
		requests++
		scores, missing, e := s.scoreBatch(ctx, cfg.ChannelModel, batch)
		if e != nil {
			msg := strings.ToLower(e.Error())
			if strings.Contains(msg, "429") || strings.Contains(msg, "rate limit") {
				g.failures++
				g.blocked = time.Now().Add(time.Second << min(6, g.failures))
				if ce := new(connect.Error); errors.As(e, &ce) {
					var ms int
					if _, parse := fmt.Sscan(ce.Meta().Get("X-Vtl-Retry-After-Ms"), &ms); parse == nil && ms > 0 {
						until := time.Now().Add(time.Duration(min(ms, 3600000)) * time.Millisecond)
						if until.After(g.blocked) {
							g.blocked = until
						}
					}
				}
				return result("rate_limited")
			}
			short := strings.Contains(msg, "413") || strings.Contains(msg, "too long") || strings.Contains(msg, "too large") || strings.Contains(msg, "context length") || strings.Contains(msg, "context_length") || strings.Contains(msg, "truncat") || strings.Contains(msg, "unexpected eof") || strings.Contains(msg, "上下文过长")
			if !short || n == 1 {
				g.failures++
				if g.failures >= 3 {
					g.blocked = time.Now().Add(time.Minute)
				}
				return result("unavailable")
			}
			missing = batch
		}
		out.Scores = append(out.Scores, scores...)
		if len(missing) > 0 {
			if n == 1 {
				return result("incomplete")
			}
			limit = max(1, n/2)
			g.limits[cfg.ChannelModel] = limit
		}
		remaining = append(append([]*jev.RollbackCandidate{}, missing...), remaining[n:]...)
	}
	out.BatchLimit = uint32(limit)
	if len(remaining) > 0 {
		return result("incomplete")
	}
	g.failures = 0
	return result("")
}
func (s *Service) scoreBatch(ctx context.Context, model string, in []*jev.RollbackCandidate) ([]*jev.RollbackScore, []*jev.RollbackCandidate, error) {
	q := map[string]*mg.SystemOneQuestion{}
	for i, c := range in {
		// The local id is never sent to the provider. Restrict even metadata to a small vocabulary.
		category := "other"
		switch c.Category {
		case "output", "generated", "data", "docs", "source", "assets", "temp":
			category = c.Category
		}
		ext := "other"
		switch c.Extension {
		case ".json", ".csv", ".txt", ".bin", ".dat", ".xml", ".yaml", ".zip", ".sql", ".pdf", ".html", ".md", ".png", ".jpg", ".webp", "":
			ext = c.Extension
		}
		b, _ := json.Marshal(fmt.Sprintf("Should these files be preserved as project content rather than generated build output? Parent category %s, extension %s, text %t, size log2 bytes %d, count %d.", category, ext, c.Text, min(63, c.SizeBucket), min(9999, c.Count)))
		q[fmt.Sprint(i)] = &mg.SystemOneQuestion{Type: mg.SystemOneQuestionType_SYSTEM_ONE_QUESTION_TYPE_NOUL, InstructionsJson: string(b)}
	}
	res, err := s.gateway.EvaluateSystemOne(ctx, connect.NewRequest(&mg.EvaluateSystemOneRequest{TimeoutMs: 5000, Payload: &mg.SystemOneEvalPayload{Model: model, Questions: q, StateJson: "{}"}}))
	if err != nil {
		return nil, nil, err
	}
	if res.Msg.UsedLlmAdapter {
		return nil, nil, errors.New("decision channel required")
	}
	var scores []*jev.RollbackScore
	var missing []*jev.RollbackCandidate
	for i, c := range in {
		a := res.Msg.Answers[fmt.Sprint(i)]
		if a == nil || a.Type != mg.SystemOneQuestionType_SYSTEM_ONE_QUESTION_TYPE_NOUL || math.IsNaN(a.Noul) || a.Noul < 0 || a.Noul > 1 {
			missing = append(missing, c)
			continue
		}
		conf := a.Confidence
		if conf != nil && (*conf < 0 || *conf > 1 || math.IsNaN(*conf)) {
			conf = nil
		}
		scores = append(scores, &jev.RollbackScore{Id: c.Id, Score: a.Noul, Confidence: conf})
	}
	return scores, missing, nil
}

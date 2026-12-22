package service

import (
	"connectrpc.com/connect"
	"context"
	"errors"
	"strings"
	"testing"
	jev "vantaloom.dev/proto/gen/vantaloom/plugins/jev/v1"
	mg "vantaloom.dev/proto/gen/vantaloom/plugins/model_gateway/v1"
)

func TestRollbackScorerDecreasesBatchAndIsolatesBreaker(t *testing.T) {
	gw := &fakeGateway{channels: []*mg.ModelChannel{jevChannel()}}
	first := true
	gw.answer = func(r *mg.EvaluateSystemOneRequest) (*mg.EvaluateSystemOneResponse, error) {
		if len(r.Payload.Questions) > 2 {
			return nil, errors.New("HTTP 413")
		}
		a := map[string]*mg.SystemOneAnswer{}
		for id, q := range r.Payload.Questions {
			if strings.Contains(q.InstructionsJson, "private") {
				t.Fatal("metadata leak")
			}
			if first && id == "1" {
				first = false
				continue
			}
			a[id] = &mg.SystemOneAnswer{Type: mg.SystemOneQuestionType_SYSTEM_ONE_QUESTION_TYPE_NOUL, Noul: .92}
		}
		return &mg.EvaluateSystemOneResponse{Answers: a}, nil
	}
	s, _ := newTestService(t, gw, Settings{ChannelModel: "ch_jev::jev-latest"})
	r := &jev.ScoreRollbackCandidatesRequest{}
	for _, id := range []string{"a", "b", "c", "d"} {
		r.Candidates = append(r.Candidates, &jev.RollbackCandidate{Id: id, Extension: "private"})
	}
	ask := func() *jev.ScoreRollbackCandidatesResponse {
		res, e := s.ScoreRollbackCandidates(context.Background(), connect.NewRequest(r))
		if e != nil {
			t.Fatal(e)
		}
		return res.Msg
	}
	if res := ask(); len(res.Scores) != 4 || res.BatchLimit != 1 {
		t.Fatal(res)
	}
	gw.answer = func(*mg.EvaluateSystemOneRequest) (*mg.EvaluateSystemOneResponse, error) {
		return nil, errors.New("HTTP 429")
	}
	if ask().UnavailableReason != "rate_limited" || ask().UnavailableReason != "paused" || !s.admit() {
		t.Fatal("rate limit/guardrail isolation")
	}
}

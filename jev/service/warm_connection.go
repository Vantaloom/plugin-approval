package service

import (
	"context"
	"log"
	"time"

	"connectrpc.com/connect"

	jevv1 "vantaloom.dev/proto/gen/vantaloom/plugins/jev/v1"
	mgv1 "vantaloom.dev/proto/gen/vantaloom/plugins/model_gateway/v1"
)

// The JEV connection is kept warm while it is wanted (L75 phase 2).
//
// Measured in phase 1 on the real kernel: the first ScoreCommand after a while costs ≈ 2.9 s (plugins started on
// demand, the gateway reading its channel, TLS through the proxy) against ≈ 0.35 s warm — and the default JEV timeout is
// 3 s, so a cold first command often finds JEV absent. So:
//
//   - a turn that goes through the gate starts → WarmJev (via builtin.auto-approval's WarmGate): one cheap request on
//     the very client JEV scores with (the gateway's WarmUpstream → the dialect's WarmUpstreamConnection: an
//     authenticated GET of the channel's models list) opens the connection and wakes every plugin on the way;
//   - for keepWarmFor after the last demand (a WarmJev or a ScoreCommand) the connection is re-warmed whenever it has gone
//     keepAliveEvery without a successful round trip — under the common 60–75 s server idle cut-off and our 120 s
//     IdleConnTimeout;
//   - no demand for keepWarmFor ⇒ nothing goes out.
//
// Warming is not judging: it never counts in the stats and never trips the breaker. Not chosen: a longer
// IdleConnTimeout (the server closes first); a real scoring request as the warm-up (each one is a judgement and lands
// in the stats and the usage ledger).
const (
	keepWarmFor     = 10 * time.Minute
	keepAliveEvery  = 45 * time.Second
	keepAliveTick   = 15 * time.Second
	warmCallTimeout = 10 * time.Second
)

// Skip reasons of WarmJev.
const (
	warmSkipUnconfigured = "unconfigured"
	warmSkipDisabled     = "disabled"
	warmSkipPaused       = "paused"
	warmSkipFresh        = "fresh"
)

// noteDemand: something wants JEV now (a guarded turn started, a command was scored).
func (s *Service) noteDemand() {
	s.warmMu.Lock()
	s.lastDemand = s.now()
	s.warmMu.Unlock()
}

// noteRoundTrip: the connection to the channel just carried a successful request.
func (s *Service) noteRoundTrip() {
	s.warmMu.Lock()
	s.lastRoundTrip = s.now()
	s.warmMu.Unlock()
}

// warmSkip says why the connection need not or cannot be warmed now ("" = go).
func (s *Service) warmSkip(ctx context.Context, set Settings) string {
	if set.Disabled {
		return warmSkipDisabled
	}
	if ch := s.resolveChannel(ctx, set.ChannelModel); ch.reason != "" {
		return warmSkipUnconfigured
	}
	s.mu.Lock()
	paused := !s.pausedUntil.IsZero() && s.now().Before(s.pausedUntil)
	s.mu.Unlock()
	if paused {
		return warmSkipPaused
	}
	s.warmMu.Lock()
	defer s.warmMu.Unlock()
	if s.warming || (!s.lastRoundTrip.IsZero() && s.now().Sub(s.lastRoundTrip) < keepAliveEvery) {
		return warmSkipFresh
	}
	return ""
}

// WarmJev opens (or refreshes) the connection to the jev channel when it is not fresh.
func (s *Service) WarmJev(ctx context.Context, _ *connect.Request[jevv1.WarmJevRequest]) (*connect.Response[jevv1.WarmJevResponse], error) {
	set, _ := s.settings.Get()
	out := &jevv1.WarmJevResponse{}
	if reason := s.warmSkip(ctx, set); reason != "" {
		if reason == warmSkipFresh {
			s.noteDemand()
		}
		out.SkippedReason = reason
		return connect.NewResponse(out), nil
	}
	s.noteDemand()
	latency, err := s.warm(ctx, set)
	out.Warmed = true
	out.LatencyMs = uint32(latency.Milliseconds())
	if err != nil {
		out.Failure = err.Error()
	}
	return connect.NewResponse(out), nil
}

// warm sends the one cheap request (one at a time).
func (s *Service) warm(ctx context.Context, set Settings) (time.Duration, error) {
	s.warmMu.Lock()
	if s.warming {
		s.warmMu.Unlock()
		return 0, nil
	}
	s.warming = true
	s.warmMu.Unlock()
	defer func() {
		s.warmMu.Lock()
		s.warming = false
		s.warmMu.Unlock()
	}()
	wctx, cancel := context.WithTimeout(ctx, warmCallTimeout)
	defer cancel()
	started := s.now()
	_, err := s.gateway.WarmUpstream(wctx, connect.NewRequest(&mgv1.WarmUpstreamRequest{Model: set.ChannelModel}))
	elapsed := s.now().Sub(started)
	if err != nil {
		return elapsed, err
	}
	s.noteRoundTrip()
	return elapsed, nil
}

// keepAliveOnce re-warms when JEV is still wanted and the connection has gone quiet; true = it went out.
func (s *Service) keepAliveOnce(ctx context.Context) bool {
	s.warmMu.Lock()
	wanted := !s.lastDemand.IsZero() && s.now().Sub(s.lastDemand) < keepWarmFor
	s.warmMu.Unlock()
	if !wanted {
		return false
	}
	set, _ := s.settings.Get()
	if s.warmSkip(ctx, set) != "" {
		return false
	}
	if _, err := s.warm(ctx, set); err != nil && ctx.Err() == nil {
		s.logWarmFailure(err)
	}
	return true
}

// RunKeepAlive keeps the connection warm while JEV is wanted, until ctx ends.
func (s *Service) RunKeepAlive(ctx context.Context) {
	t := time.NewTicker(keepAliveTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.keepAliveOnce(ctx)
		}
	}
}

// logWarmFailure logs a failed keep-alive at most once a minute (the scoring path reports its own failures).
func (s *Service) logWarmFailure(err error) {
	s.warmMu.Lock()
	now := s.now()
	quiet := now.Sub(s.lastWarmLog) < time.Minute
	if !quiet {
		s.lastWarmLog = now
	}
	s.warmMu.Unlock()
	if !quiet {
		log.Printf("[jev] keep the connection to the jev channel warm: %v", err)
	}
}

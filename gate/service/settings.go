package service

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"vantaloom.dev/plugins/approval/gate/mechanical"
	aav1 "vantaloom.dev/proto/gen/vantaloom/plugins/auto_approval/v1"
)

// Settings is the stored configuration (<data>/auto-approval/settings.json), legacy agentSafety + approval.
// Zero values mean the default; an out-of-range number also falls back to the default (legacy: no clamping).
type Settings struct {
	ApprovalModel                 string   `json:"approvalModel"`
	ApprovalEffort                string   `json:"approvalEffort"`
	ApprovalPrompt                string   `json:"approvalPrompt"`
	DisableAcceptEditsPrefilter   bool     `json:"disableAcceptEditsPrefilter"`
	DangerReview                  string   `json:"dangerReview"`
	DangerTimeoutAction           string   `json:"dangerTimeoutAction"`
	DisableCommandAppeals         bool     `json:"disableCommandAppeals"`
	MaxCommandAppeals             uint32   `json:"maxCommandAppeals"`
	AutoHumanWaitSec              uint32   `json:"autoHumanWaitSec"`
	DangerWindowSec               uint32   `json:"dangerWindowSec"`
	ApprovalJudgeTimeoutSec       uint32   `json:"approvalJudgeTimeoutSec"`
	DisabledRiskFactors           []string `json:"disabledRiskFactors"`
	DisableReadOnlyAllowlist      bool     `json:"disableReadOnlyAllowlist"`
	DisableMechanicalHardRefuse   bool     `json:"disableMechanicalHardRefuse"`
	DisableHardRefuseInjection    bool     `json:"disableHardRefuseInjection"`
	DisableHardRefuseRepoDestroy  bool     `json:"disableHardRefuseRepoDestroy"`
	DisableHardRefuseDownloadExec bool     `json:"disableHardRefuseDownloadExec"`
}

// DefaultSettings are all zero: every number at its built-in default, no approval model.
var DefaultSettings = Settings{DisabledRiskFactors: []string{}}

const (
	defaultMaxCommandAppeals = 2
	hardMaxCommandAppeals    = 5
	defaultAutoHumanWaitSec  = 60
	defaultDangerWindowSec   = 30
	defaultJudgeTimeoutSec   = 45

	DangerReviewReflection = "reflection"
	DangerReviewWindow     = "window"
)

func within(v, lo, hi, def uint32) uint32 {
	if v < lo || v > hi {
		return def
	}
	return v
}

func (s Settings) maxAppeals() int {
	return int(within(s.MaxCommandAppeals, 1, hardMaxCommandAppeals, defaultMaxCommandAppeals))
}

func (s Settings) autoHumanWait() time.Duration {
	return time.Duration(within(s.AutoHumanWaitSec, 5, 3600, defaultAutoHumanWaitSec)) * time.Second
}

func (s Settings) dangerWindow() time.Duration {
	return time.Duration(within(s.DangerWindowSec, 3, 600, defaultDangerWindowSec)) * time.Second
}

func (s Settings) judgeTimeout() time.Duration {
	return time.Duration(within(s.ApprovalJudgeTimeoutSec, 5, 600, defaultJudgeTimeoutSec)) * time.Second
}

// reflectionRoundTimeout = max(90 s, the judge timeout) (legacy selfReflectionTimeout).
func (s Settings) reflectionRoundTimeout() time.Duration {
	if j := s.judgeTimeout(); j > 90*time.Second {
		return j
	}
	return 90 * time.Second
}

// selfReflection: only an explicit "window" turns reflection off (legacy EffectiveDangerReview).
func (s Settings) selfReflection() bool { return s.DangerReview != DangerReviewWindow }

// dangerTimeoutRejects: only an explicit "reject" (legacy EffectiveDangerTimeoutAction).
func (s Settings) dangerTimeoutRejects() bool { return s.DangerTimeoutAction == "reject" }

func (s Settings) appealsEnabled() bool { return !s.DisableCommandAppeals }

func (s Settings) policy() mechanical.Policy {
	return mechanical.PolicyFor(s.DisabledRiskFactors, s.DisableReadOnlyAllowlist, s.DisableMechanicalHardRefuse)
}

func (s Settings) hardRefuse() hardRefuseCategories {
	return hardRefuseCategories{
		Injection:    !s.DisableHardRefuseInjection,
		RepoDestroy:  !s.DisableHardRefuseRepoDestroy,
		DownloadExec: !s.DisableHardRefuseDownloadExec,
	}
}

var validEfforts = map[string]bool{"": true, "none": true, "minimal": true, "low": true, "medium": true, "high": true, "xhigh": true}

func settingsToProto(s Settings) *aav1.AutoApprovalSettings {
	return &aav1.AutoApprovalSettings{
		ApprovalModel:                 s.ApprovalModel,
		ApprovalEffort:                s.ApprovalEffort,
		ApprovalPrompt:                s.ApprovalPrompt,
		DisableAcceptEditsPrefilter:   s.DisableAcceptEditsPrefilter,
		DangerReview:                  s.DangerReview,
		DangerTimeoutAction:           s.DangerTimeoutAction,
		DisableCommandAppeals:         s.DisableCommandAppeals,
		MaxCommandAppeals:             s.MaxCommandAppeals,
		AutoHumanWaitSec:              s.AutoHumanWaitSec,
		DangerWindowSec:               s.DangerWindowSec,
		ApprovalJudgeTimeoutSec:       s.ApprovalJudgeTimeoutSec,
		DisabledRiskFactors:           slices.Clone(s.DisabledRiskFactors),
		DisableReadOnlyAllowlist:      s.DisableReadOnlyAllowlist,
		DisableMechanicalHardRefuse:   s.DisableMechanicalHardRefuse,
		DisableHardRefuseInjection:    s.DisableHardRefuseInjection,
		DisableHardRefuseRepoDestroy:  s.DisableHardRefuseRepoDestroy,
		DisableHardRefuseDownloadExec: s.DisableHardRefuseDownloadExec,
	}
}

func defaultsProto() *aav1.AutoApprovalSettings {
	return &aav1.AutoApprovalSettings{
		DangerReview:            DangerReviewReflection,
		DangerTimeoutAction:     "approve",
		MaxCommandAppeals:       defaultMaxCommandAppeals,
		AutoHumanWaitSec:        defaultAutoHumanWaitSec,
		DangerWindowSec:         defaultDangerWindowSec,
		ApprovalJudgeTimeoutSec: defaultJudgeTimeoutSec,
		DisabledRiskFactors:     []string{},
	}
}

// settingsFromProto validates what the settings page sends (the page blocks out-of-range input).
func settingsFromProto(in *aav1.AutoApprovalSettings) (Settings, error) {
	if in == nil {
		return Settings{}, fmt.Errorf("settings are required")
	}
	out := Settings{
		ApprovalModel:                 strings.TrimSpace(in.GetApprovalModel()),
		ApprovalEffort:                strings.TrimSpace(in.GetApprovalEffort()),
		ApprovalPrompt:                strings.TrimSpace(in.GetApprovalPrompt()),
		DisableAcceptEditsPrefilter:   in.GetDisableAcceptEditsPrefilter(),
		DangerReview:                  strings.TrimSpace(in.GetDangerReview()),
		DangerTimeoutAction:           strings.TrimSpace(in.GetDangerTimeoutAction()),
		DisableCommandAppeals:         in.GetDisableCommandAppeals(),
		MaxCommandAppeals:             in.GetMaxCommandAppeals(),
		AutoHumanWaitSec:              in.GetAutoHumanWaitSec(),
		DangerWindowSec:               in.GetDangerWindowSec(),
		ApprovalJudgeTimeoutSec:       in.GetApprovalJudgeTimeoutSec(),
		DisableReadOnlyAllowlist:      in.GetDisableReadOnlyAllowlist(),
		DisableMechanicalHardRefuse:   in.GetDisableMechanicalHardRefuse(),
		DisableHardRefuseInjection:    in.GetDisableHardRefuseInjection(),
		DisableHardRefuseRepoDestroy:  in.GetDisableHardRefuseRepoDestroy(),
		DisableHardRefuseDownloadExec: in.GetDisableHardRefuseDownloadExec(),
		DisabledRiskFactors:           []string{},
	}
	if out.ApprovalModel != "" && !strings.Contains(out.ApprovalModel, "::") {
		return Settings{}, fmt.Errorf("approval model %q is not <channel id>::<model id>", out.ApprovalModel)
	}
	if !validEfforts[out.ApprovalEffort] {
		return Settings{}, fmt.Errorf("unknown effort %q", out.ApprovalEffort)
	}
	if out.DangerReview != "" && out.DangerReview != DangerReviewReflection && out.DangerReview != DangerReviewWindow {
		return Settings{}, fmt.Errorf("danger review must be reflection or window")
	}
	if out.DangerTimeoutAction != "" && out.DangerTimeoutAction != "approve" && out.DangerTimeoutAction != "reject" {
		return Settings{}, fmt.Errorf("danger timeout action must be approve or reject")
	}
	ranges := []struct {
		name      string
		v, lo, hi uint32
	}{
		{"maxCommandAppeals", out.MaxCommandAppeals, 1, hardMaxCommandAppeals},
		{"autoHumanWaitSec", out.AutoHumanWaitSec, 5, 3600},
		{"dangerWindowSec", out.DangerWindowSec, 3, 600},
		{"approvalJudgeTimeoutSec", out.ApprovalJudgeTimeoutSec, 5, 600},
	}
	for _, r := range ranges {
		if r.v != 0 && (r.v < r.lo || r.v > r.hi) {
			return Settings{}, fmt.Errorf("%s must be %d–%d", r.name, r.lo, r.hi)
		}
	}
	seen := map[string]bool{}
	for _, f := range in.GetDisabledRiskFactors() {
		f = strings.TrimSpace(f)
		if f == "" || seen[f] {
			continue
		}
		if !mechanical.IsTunableRiskFactor(f) {
			return Settings{}, fmt.Errorf("risk factor %q cannot be switched off", f)
		}
		seen[f] = true
		out.DisabledRiskFactors = append(out.DisabledRiskFactors, f)
	}
	return out, nil
}

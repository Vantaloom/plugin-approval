package service

import "vantaloom.dev/plugins/approval/gate/mechanical"

// ladder.go — the ONLY place that decides which gate a tool call goes through (legacy command_ladder.go, 0.16.3+).
// A pure function: no events, no records, no model calls, so every rung is pinned by a test.
//
//	审批模式 = a risky command needs a person. With an approval model the model pre-screens first (it runs what it
//	           can vouch for, cards only what it cannot); the human card always stays — that is approval mode's promise.
//	自动模式 = never an approval-model verdict, never a human card. A risky command first goes past the semantic
//	           guardrail (JEV; when JEV has no opinion, the approval model scores the same domains in its place).
//	           Only high confidence stops it — danger reflection (default) or the guardrail window; the rest runs.
//	           With no semantic eye at all, every mechanically risky command goes to reflection: the party that holds
//	           the context thinks it over.
//	危险模式 = never reaches this function (the caller lets everything through).
//
// System-destructive commands are hard-refused in both approval and auto mode.

type gateStep int

const (
	stepExecute gateStep = iota
	stepHardRefuse
	stepDangerWindow
	stepAIJudge
	stepHumanGate
	stepSelfReflection
	stepSemanticScreen
)

type gateInput struct {
	// Mode is the normalized mode (mechanical.ModeApproval / ModeAuto).
	Mode           string
	Classification mechanical.Classification
	// SemanticHigh: the top domain ≥ the high-confidence threshold (JEV or the stand-in), or a critical delete preview.
	SemanticHigh bool
	// SemanticAnswered: the semantic layer gave an opinion on this command (high or not).
	SemanticAnswered bool
	// ScreenAttempted: auto mode already asked the approval model to stand in (successfully or not).
	ScreenAttempted bool
	// HasApprovalModel: approval mode pre-screens with it; auto mode stands it in for JEV.
	HasApprovalModel bool
	// SelfReflection: auto mode's high-confidence handling is reflection (the zero value is the window: a forgotten
	// field yields a card, never a silent model call).
	SelfReflection   bool
	DisablePrefilter bool
}

type gatePlan struct {
	Step   gateStep
	Ledger string
}

// planGate decides one tool call (legacy planCommandGate).
func planGate(in gateInput) gatePlan {
	if in.Classification.Safety == mechanical.Dangerous {
		return gatePlan{Step: stepHardRefuse, Ledger: "hardRefuse"}
	}
	if !in.Classification.NeedsApproval(in.Mode) {
		return gatePlan{Step: stepExecute, Ledger: "none"}
	}
	if in.Mode == mechanical.ModeAuto {
		return planAutoModeGate(in)
	}
	if in.HasApprovalModel && in.Mode == mechanical.ModeApproval && !in.DisablePrefilter {
		return gatePlan{Step: stepAIJudge, Ledger: "prefilter"}
	}
	return gatePlan{Step: stepHumanGate, Ledger: "human"}
}

// planAutoModeGate: where an auto-mode command that needs review goes (legacy planAutoModeGate).
func planAutoModeGate(in gateInput) gatePlan {
	// a) Incidental only (network, managing processes), factor-driven, no semantic alarm: runs directly.
	if !in.SemanticHigh && in.Classification.FactorDriven && mechanical.AllFactorsIncidental(in.Classification.RiskFactors) {
		return gatePlan{Step: stepExecute, Ledger: "autoLow"}
	}
	// b) The semantic guardrail says high confidence: stop.
	if in.SemanticHigh {
		return autoReviewPlan(in)
	}
	// c) Scored and below high: run ("only what JEV thinks is really dangerous gets reflected").
	if in.SemanticAnswered {
		return gatePlan{Step: stepExecute, Ledger: "autoScreened"}
	}
	// d) No semantic opinion, an approval model exists: let it score in JEV's place, then decide again.
	if in.HasApprovalModel && !in.ScreenAttempted {
		return gatePlan{Step: stepSemanticScreen, Ledger: "autoScreen"}
	}
	// e) No eye at all (or the stand-in failed): the party holding the context thinks it over.
	return autoReviewPlan(in)
}

func autoReviewPlan(in gateInput) gatePlan {
	if in.SelfReflection {
		return gatePlan{Step: stepSelfReflection, Ledger: "selfReflection"}
	}
	return gatePlan{Step: stepDangerWindow, Ledger: "dangerWindow"}
}

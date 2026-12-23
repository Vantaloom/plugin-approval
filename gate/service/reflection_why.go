package service

import "strings"

// reflectionProblem is an answer the reflection could not use. code goes into the record (the workbench words it in the
// user's language), text onto the card.
type reflectionProblem struct{ marker, code, text string }

// What builtin.danger-reflection finds wrong with an answer. It words these for the agent it asks once more
// ("你调用了工具，……"); marker recognises that wording, which stays between the two of them.
var reflectionProblems = []reflectionProblem{
	{"你调用了工具", "called_tool", "它去调用了工具，没有回答"},
	{"回复是空的", "empty", "它没有回答"},
	{"没有 <DangerDecision> 标签", "no_verdict", "它回答了，但没有说放行还是取消"},
	{"互相矛盾", "contradicts", "它前后给了相反的结论"},
	{"不是合法的裁决", "invalid", "它给的结论既不是放行也不是取消"},
}

// reflectionWhy says why a reflection had no conclusion, to the user: what the record keeps and what the card shows. An
// error that was reported stays as it was.
func reflectionWhy(failure string) (record, card string) {
	failure = strings.TrimSpace(failure)
	if strings.HasPrefix(failure, "反思没有给出有效的裁决") {
		for _, p := range reflectionProblems {
			if strings.Contains(failure, p.marker) {
				return p.code, p.text
			}
		}
	}
	failure = strings.TrimPrefix(failure, "反思调用失败：")
	return failure, failure
}

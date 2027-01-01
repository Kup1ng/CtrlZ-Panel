package hubdomtest

import (
	"encoding/json"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// Result is the stored form of a node's answer, the JSON object of the `result` column and, member for member, of the DomainTestResult schema of
// api/openapi.yaml. The hub writes it and the api reads it back into the generated type, so the two spell the same names; the enums are
// names and not numbers because the page shows them and the node's numbering is not an API.
type Result struct {
	Rcode          uint32   `json:"rcode"`
	RD             bool     `json:"rd"`
	RA             bool     `json:"ra"`
	AD             bool     `json:"ad"`
	CD             bool     `json:"cd"`
	Answers        []Ans    `json:"answers"`
	Action         string   `json:"action"`
	Stage          string   `json:"stage"`
	DecisionRef    string   `json:"decision_ref"`
	Slot           uint32   `json:"slot"`
	Location       uint32   `json:"location"`
	Flags          []string `json:"flags"`
	TrafficCat     uint32   `json:"traffic_cat"`
	Trace          []Step   `json:"trace"`
	ConfigSeq      uint64   `json:"config_seq"`
	CatalogVersion uint64   `json:"catalog_version"`
	LatencyUS      uint32   `json:"latency_us"`
}

// Ans is one answer record.
type Ans struct {
	Type string `json:"type"`
	TTL  uint32 `json:"ttl"`
	Data string `json:"data"`
}

// Step is one step of the trace: a level of the decision and whether it decided.
type Step struct {
	Level  uint32 `json:"level"`
	Stage  string `json:"stage"`
	Slot   uint32 `json:"slot"`
	Hit    bool   `json:"hit"`
	Detail string `json:"detail"`
}

func actionName(a commonv1.Action) string {
	switch a {
	case commonv1.Action_ACTION_BLOCK:
		return "block"
	case commonv1.Action_ACTION_BYPASS:
		return "bypass"
	case commonv1.Action_ACTION_REDIRECT:
		return "redirect"
	}
	return "none"
}

func stageName(s commonv1.Stage) string {
	switch s {
	case commonv1.Stage_STAGE_RULE:
		return "rule"
	case commonv1.Stage_STAGE_GEO:
		return "geo"
	case commonv1.Stage_STAGE_SERVICE:
		return "service"
	case commonv1.Stage_STAGE_FILTER:
		return "filter"
	case commonv1.Stage_STAGE_DEFAULT:
		return "default"
	case commonv1.Stage_STAGE_SYSTEM:
		return "system"
	case commonv1.Stage_STAGE_SOFT_DISABLED:
		return "soft_disabled"
	}
	return "none"
}

// Encode turns a validated DomainTestResult into what the row stores: the error of the node and no JSON when it sent one, else the JSON of
// a complete answer. A result that carries both was refused by the validator before it got here (shared/wire), so neither side has to
// pick. The JSON is far under the 128 KiB the column allows: the validator bounds every string to printable ASCII and the whole message to
// 32 KiB, and the largest such message is under 80 KiB of text (p5-analytics 3.3 item 5).
func Encode(r *hubv1.DomainTestResult) (errCode string, js []byte, err error) {
	if r.Error != "" {
		return r.Error, nil, nil
	}
	out := Result{
		Rcode: r.Rcode, RD: r.Rd, RA: r.Ra, AD: r.Ad, CD: r.Cd,
		Answers: make([]Ans, 0, len(r.Answers)), Action: actionName(r.Action), Stage: stageName(r.Stage), DecisionRef: r.DecisionRef,
		Slot: r.Slot, Location: r.Location, Flags: append([]string{}, r.Flags...), TrafficCat: r.TrafficCat,
		Trace: make([]Step, 0, len(r.Trace)), ConfigSeq: r.ConfigSeq, CatalogVersion: r.CatalogVersion, LatencyUS: r.LatencyUs,
	}
	for _, a := range r.Answers {
		out.Answers = append(out.Answers, Ans{Type: a.Type, TTL: a.Ttl, Data: a.Data})
	}
	for _, s := range r.Trace {
		out.Trace = append(out.Trace, Step{Level: s.Level, Stage: stageName(s.Stage), Slot: s.Slot, Hit: s.Hit, Detail: s.Detail})
	}
	js, err = json.Marshal(out)
	return "", js, err
}

package risk

import "fmt"

type Inputs struct {
	ConfidentialityLifetime *float64 `json:"confidentiality_lifetime,omitempty"`
	Sensitivity             *float64 `json:"sensitivity,omitempty"`
	Exposure                *float64 `json:"exposure,omitempty"`
	Criticality             *float64 `json:"criticality,omitempty"`
	LeadTime                *float64 `json:"lead_time,omitempty"`
}
type Result struct {
	Score         *float64           `json:"score,omitempty"`
	Provisional   bool               `json:"provisional"`
	Missing       []string           `json:"missing"`
	Contributions map[string]float64 `json:"contributions,omitempty"`
	Explanation   string             `json:"explanation"`
}

func Score(i Inputs) (Result, error) {
	weights := map[string]struct {
		v *float64
		w float64
	}{"confidentiality_lifetime": {i.ConfidentialityLifetime, .30}, "sensitivity": {i.Sensitivity, .25}, "network_exposure": {i.Exposure, .20}, "business_criticality": {i.Criticality, .15}, "migration_lead_time": {i.LeadTime, .10}}
	r := Result{Provisional: true, Missing: []string{}, Contributions: map[string]float64{}, Explanation: "Deterministic prioritization from supplied business inputs; not a prediction of quantum attack probability."}
	total := 0.0
	for name, x := range weights {
		if x.v == nil {
			r.Missing = append(r.Missing, name)
			continue
		}
		if *x.v < 0 || *x.v > 100 {
			return r, fmt.Errorf("%s must be between 0 and 100", name)
		}
		c := *x.v * x.w
		r.Contributions[name] = c
		total += c
	}
	if len(r.Missing) == 0 {
		r.Score = &total
		r.Provisional = false
	}
	return r, nil
}

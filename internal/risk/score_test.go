package risk

import "testing"

func ptr(v float64) *float64 { return &v }
func TestScoreRequiresAllInputs(t *testing.T) {
	r, err := Score(Inputs{Sensitivity: ptr(80)})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Provisional || r.Score != nil || len(r.Missing) != 4 {
		t.Fatalf("unexpected result: %+v", r)
	}
}
func TestScoreWeightedAndBounded(t *testing.T) {
	r, err := Score(Inputs{ConfidentialityLifetime: ptr(100), Sensitivity: ptr(80), Exposure: ptr(50), Criticality: ptr(60), LeadTime: ptr(40)})
	if err != nil {
		t.Fatal(err)
	}
	if r.Score == nil || *r.Score != 73 || r.Provisional {
		t.Fatalf("unexpected score: %+v", r)
	}
	_, err = Score(Inputs{Sensitivity: ptr(101)})
	if err == nil {
		t.Fatal("expected range validation")
	}
}

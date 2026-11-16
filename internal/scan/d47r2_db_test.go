package scan

import (
	"encoding/json"
	"testing"
)

// TestCloudDroppedResult (D47-11, the round 2 `crlow`/`cr` pair): scan 1 opens two IAM findings of d47-nomfa. In
// scan 2 Prowler drops both results (module finding, ValidationError) while the checks ran for another user in the
// same region: both stay open, nothing is fixed, the gap names both checks. Control: a clean log fixes them.
func TestCloudDroppedResult(t *testing.T) {
	s, ctx := cloudDBService(t)
	const mfa, key = "iam_user_mfa_enabled_console_access", "iam_user_no_setup_initial_access_key"
	res := func(st, check, user string) string {
		return prowlerResult(st, check, "iam", "A", "arn:aws:iam::A:user/"+user)
	}
	sc1 := cloudScan(t, ctx, s, "aws", []string{res("FAIL", mfa, "d47-nomfa"), res("FAIL", key, "d47-nomfa"), res("PASS", mfa, "other"), res("PASS", key, "other")}, "")
	if sc1.Status != "done" || *sc1.NewFindings != 2 {
		t.Fatalf("scan 1: %+v", sc1)
	}
	open := func() (n int) {
		s.Pool.QueryRow(ctx, "SELECT count(*) FROM finding WHERE kind = 'cloud' AND status = 'open' AND resource LIKE '%d47-nomfa'").Scan(&n)
		return n
	}
	sc2 := cloudScan(t, ctx, s, "aws", []string{res("PASS", mfa, "other"), res("PASS", key, "other")}, droppedRecs(mfa)+droppedRecs(key))
	var gaps []coverageGap
	if err := json.Unmarshal(sc2.CoverageGaps, &gaps); err != nil {
		t.Fatal(err)
	}
	if *sc2.FixedFindings != 0 || open() != 2 || len(gaps) != 1 || gaps[0].Service != "iam" || gaps[0].Reason != cloudDropped ||
		len(gaps[0].Examples) != 2 || gaps[0].Examples[0] != mfa || gaps[0].Examples[1] != key {
		t.Errorf("dropped: fixed %d, open %d, gaps %+v", *sc2.FixedFindings, open(), gaps)
	}
	sc3 := cloudScan(t, ctx, s, "aws", []string{res("PASS", mfa, "other"), res("PASS", key, "other")}, "")
	if *sc3.FixedFindings != 2 || open() != 0 {
		t.Errorf("control: fixed %d, open %d", *sc3.FixedFindings, open())
	}
}

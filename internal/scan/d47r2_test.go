package scan

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/berite-dev/berite/internal/docker"
)

// Module "finding" as Prowler 5.47.0 logs a result it drops (finding.py:586/596, by-hand run of the D47 round 2 `cr`
// case): a "has no resource_uid" line, then the ValidationError quoting the check's metadata.
func droppedRecs(check string) string {
	return logRec("ERROR", "finding", "Check "+check+" has no resource_uid.") +
		logRec("ERROR", "finding", "ValidationError[594]: 1 validation error for Finding\nresource_uid\n  none is not an allowed value "+
			"(type=type_error.none.not_allowed) - {'metadata': CheckMetadata(Provider='aws', CheckID='"+check+"', CheckTitle='x'), 'resource_name': 'd47-nomfa'}")
}

// TestParseProwlerLogDropped (D47-11): a result Prowler drops names its check (dropped, a gap of the check's service);
// a dropped result without a check id makes the log blind.
func TestParseProwlerLogDropped(t *testing.T) {
	lg := parseProwlerLog(strings.NewReader(droppedRecs("iam_user_mfa_enabled_console_access")+droppedRecs("iam_user_no_setup_initial_access_key")), "aws")
	want := []string{"iam_user_mfa_enabled_console_access", "iam_user_no_setup_initial_access_key"}
	if lg.blind != "" || !slices.Equal(lg.dropped, want) || len(lg.gaps) != 1 || lg.gaps[0].Service != "iam" ||
		lg.gaps[0].Reason != cloudDropped || lg.gaps[0].Count != 4 || !slices.Equal(lg.gaps[0].Examples, want) {
		t.Errorf("blind %q dropped %v gaps %+v", lg.blind, lg.dropped, lg.gaps)
	}
	if lg := parseProwlerLog(strings.NewReader(logRec("ERROR", "finding", "ValidationError[594]: something else")), "aws"); lg.blind == "" {
		t.Errorf("no check id: not blind, %+v", lg)
	}
}

// TestCloudFailedClass (BUG-D47-05): Azure with no DNS (real stderr of the round 2 by-hand run) is cloud_unreachable,
// although the 500-character message the scan keeps holds only ClientAuthenticationError. Through a real sandbox
// (berite-zap for sh) that prints it and exits 1, as Prowler does.
func TestCloudFailedClass(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "prowler", "azure-nodns.stderr"))
	if err != nil {
		t.Fatal(err)
	}
	if head := redact(string(b)); strings.Contains(head, "Failed to resolve") || !strings.Contains(head, "ClientAuthenticationError") {
		t.Fatalf("fixture no longer shows the cut: %q", head)
	}
	if c := cloudFailed(string(b)); c != "cloud_unreachable" {
		t.Errorf("no DNS: %q", c)
	}
	if c := cloudFailed("ClientAuthenticationError: invalid client secret"); c != "cloud_auth" {
		t.Errorf("bad keys: %q", c)
	}
	needImage(t, "berite-zap:2.17.0")
	s := &Service{Docker: docker.New("/var/run/docker.sock")}
	sc := prowler
	sc.image, sc.cmd, sc.env, sc.memory = "berite-zap:2.17.0", []string{"sh", "-c", `printf %s "$E" >&2; exit 1`}, []string{"E=" + string(b)}, 0
	err = s.sandboxed(context.Background(), &sc, docker.Spec{User: "1000:1000"}, func(io.Reader) error { return nil })
	if ce := (*classErr)(nil); !errors.As(err, &ce) || ce.class != "cloud_unreachable" {
		t.Errorf("sandboxed: %v", err)
	}
}

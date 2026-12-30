package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestTokens(t *testing.T) {
	var log *bytes.Buffer
	owner, api := accountsDB(t)
	log = captureLog(t)
	base, stop := startAPI(t, api, nil)
	addPerson(t, owner, "root", true, "viewer", 1)
	efe := addPerson(t, owner, "efe", false, "member", 1)
	ada := addPerson(t, owner, "ada", false, "lead", 1)
	admin, member, lead := newBrowser(t, base).signIn("root"), newBrowser(t, base).signIn("efe"), newBrowser(t, base).signIn("ada")
	fill(t, owner, t.TempDir(), "/there")

	for body, text := range map[string]string{`{}`: "name must be", `{"name":" "}`: "name must be", `{"name":"x","days":0}`: "days must be 1 to 365", `{"name":"x","days":366}`: "days must be 1 to 365",
		`{"name":"x","days":-1}`: "days must be 1 to 365", `{"name":"x","expires":"never"}`: "unknown field"} {
		member.want(400, text, "POST", "/v1/tokens", body)
	}
	// a stolen session is not enough: a token would live on after it
	member.want(403, "this needs your own password again", "POST", "/v1/tokens", `{"name":"x"}`)
	member.want(403, "your password is wrong", "POST", "/v1/tokens", `{"name":"x","confirm":"a wrong password"}`)
	if n := column(t, owner, `SELECT count(*)::text FROM token`)[0]; n != "0" {
		t.Errorf("%s tokens without the password", n)
	}
	confirm := `"confirm":"` + goodPassword + `"}`
	for _, days := range []int{0, 1, 365} { // 0: not said
		body := `{"name":"mine",` + confirm
		if days > 0 {
			body = fmt.Sprintf(`{"name":"mine","days":%d,`, days) + confirm
		} else {
			days = 90
		}
		out := member.want(201, `"read_only":false`, "POST", "/v1/tokens", body)
		var made struct {
			Expires time.Time `json:"expires_at"`
			Created time.Time `json:"created_at"`
		}
		if err := json.Unmarshal([]byte(out), &made); err != nil || made.Expires.Sub(made.Created).Round(time.Hour) != time.Duration(days)*24*time.Hour {
			t.Errorf("%d days: %v to %v, %v", days, made.Created, made.Expires, err)
		}
	}
	token := member.newToken(`{"name":"laptop"}`)
	if n := column(t, owner, `SELECT count(*)::text FROM token WHERE hash = sha256($1::text::bytea) AND name = 'laptop'`, token); n[0] != "1" {
		t.Error("the token's SHA-256 isn't what is stored")
	}
	if out := member.want(200, `"name":"laptop"`, "GET", "/v1/tokens", ""); strings.Contains(out, "brt_") || strings.Contains(out, "hash") || strings.Count(out, `"name":"mine"`) != 3 {
		t.Error("the list shows a secret or not every token")
	}

	// whose, and who may ask
	agent := script(t, base, token)
	agent.want(200, `"name":"efe","read_only":false,"role":"member","via":"token"}`, "GET", "/v1/me", "")
	reading := script(t, base, member.newToken(`{"name":"reading","read_only":true}`))
	reading.want(200, `"read_only":true`, "GET", "/v1/me", "")
	script(t, base, "tok").want(200, `"via":"shared"`, "GET", "/v1/me", "")
	other := fmt.Sprintf("/v1/tokens?account=%d", efe)
	lead.want(403, "your role can't do this", "GET", other, "")
	lead.want(200, `{"tokens":[]}`, "GET", fmt.Sprintf("/v1/tokens?account=%d", ada), "")
	admin.want(200, `"name":"laptop"`, "GET", other, "")
	admin.want(404, "account not found", "GET", "/v1/tokens?account=x", "")
	admin.want(200, `"tokens":5`, "GET", "/v1/accounts", "")

	// for another account: Admins, and only one for CI
	exec(t, owner, `INSERT INTO account (name, ci) VALUES ('build', true); INSERT INTO membership SELECT id, 1, 'viewer' FROM account WHERE ci`)
	ci := column(t, owner, `SELECT id::text FROM account WHERE ci`)[0]
	lead.want(403, "your role can't do this", "POST", "/v1/tokens", `{"name":"x","account_id":`+ci+`,`+confirm)
	admin.want(409, "for yourself or for an account for CI only", "POST", "/v1/tokens", fmt.Sprintf(`{"name":"x","account_id":%d,`, efe)+confirm)
	admin.want(404, "account not found", "POST", "/v1/tokens", `{"name":"x","account_id":999,`+confirm)
	build := script(t, base, admin.newToken(`{"name":"nightly","account_id":`+ci+`}`))
	build.want(200, `"name":"build"`, "GET", "/v1/me", "")

	// the header counts, also a wrong one next to a good cookie; only the Basic login of a proxy in front of Berite is none
	for header, want := range map[string]string{"Bearer wrong": "", "": "", "Basic x": "root", "basic x": "root", "Basic": "", "Bearer " + token: "efe"} { // "" = 401
		r, _ := http.NewRequest("GET", base+"/v1/me", nil)
		r.Host = "localhost"
		r.Header.Set("Authorization", header)
		r.AddCookie(&http.Cookie{Name: "berite_session", Value: admin.jar["berite_session"]})
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		var who struct{ Name string }
		json.NewDecoder(res.Body).Decode(&who)
		res.Body.Close()
		if who.Name != want || (res.StatusCode == 401) != (want == "") {
			t.Errorf("a cookie and a header of %d characters: %d as %q", len(header), res.StatusCode, who.Name)
		}
	}

	// the last use, at most once a minute
	used := `SELECT coalesce((now() - used_at < interval '30 seconds')::text, 'never') FROM `
	for table, b := range map[string]*browser{`token WHERE name = 'laptop'`: agent, `shared_token`: script(t, base, "tok")} {
		name, _, _ := strings.Cut(table, " ")
		for _, c := range []struct{ was, want string }{{"NULL", "true"}, {"now() - interval '50 seconds'", "false"}, {"now() - interval '61 seconds'", "true"}} {
			exec(t, owner, `UPDATE `+name+` SET used_at = `+c.was)
			b.want(200, "", "GET", "/v1/scans", "")
			if got := column(t, owner, used+table)[0]; got != c.want {
				t.Errorf("%s last used %s, then once more: %s, want %s", table, c.was, got, c.want)
			}
		}
	}

	// a smaller role counts at the next request
	ignore := `{"status":"ignored","reason":"false_positive"}`
	agent.want(200, `"status":"ignored"`, "PATCH", "/v1/findings/1", ignore)
	agent.want(200, `"status":"open"`, "PATCH", "/v1/findings/1", `{"status":"open"}`)
	reading.want(403, "this token may only read", "PATCH", "/v1/findings/1", ignore)
	admin.want(200, `"role":"viewer"`, "PATCH", fmt.Sprintf("/v1/accounts/%d", efe), `{"role":"viewer"}`)
	agent.want(403, "your role can't do this", "PATCH", "/v1/findings/1", ignore)
	agent.want(200, `"isError":true`, "POST", "/mcp", rpc("tools/call", "set_finding_status", `{"id":1,"status":"ignored","reason":"false_positive","note":"n"}`))
	if s := column(t, owner, `SELECT status FROM finding`)[0]; s != "open" {
		t.Errorf("a Viewer's token made the finding %s", s)
	}

	// one's own, for Admins any
	id := column(t, owner, `SELECT id::text FROM token WHERE name = 'laptop'`)[0]
	lead.want(404, "token not found", "DELETE", "/v1/tokens/"+id, "")
	lead.want(404, "token not found", "DELETE", "/v1/tokens/x", "")
	agent.want(200, "", "GET", "/v1/me", "")
	member.want(204, "", "DELETE", "/v1/tokens/"+id, "")
	agent.want(401, "not signed in", "GET", "/v1/me", "")
	admin.want(204, "", "DELETE", "/v1/tokens/"+column(t, owner, `SELECT id::text FROM token WHERE name = 'reading'`)[0], "")
	reading.want(401, "not signed in", "GET", "/v1/me", "")

	// a switched-off account's tokens are gone for good
	admin.want(200, `"tokens":0`, "PATCH", "/v1/accounts/"+ci, `{"active":false}`)
	build.want(401, "not signed in", "GET", "/v1/me", "")
	admin.want(409, "switched off", "POST", "/v1/tokens", `{"name":"x","account_id":`+ci+`,`+confirm)
	admin.want(200, "", "PATCH", "/v1/accounts/"+ci, `{"active":true}`)
	build.want(401, "not signed in", "GET", "/v1/me", "")
	// and one that is still there doesn't count while the account is off
	exec(t, owner, `INSERT INTO token (account_id, name, hash, read_only, expires_at) VALUES ($1, 'left', sha256('brt_left'), false, now() + interval '1 day')`, ada)
	left := script(t, base, "brt_left")
	left.want(200, "ada", "GET", "/v1/me", "")
	exec(t, owner, `UPDATE account SET active = false WHERE id = $1`, ada)
	left.want(401, "not signed in", "GET", "/v1/me", "")

	stop()
	lines := strings.Join(auditLines(t, owner), "\n")
	for _, want := range []string{fmt.Sprintf(`%d|efe|session|token.new|laptop|{"days": 90, "account": "efe", "read_only": false}`, efe), `|root|session|token.new|nightly|{"days": 90, "account": "build", "read_only": false}`,
		fmt.Sprintf(`%d|efe|session|token.delete|laptop|{"account": "efe"}`, efe), `|root|session|token.delete|reading|{"account": "efe"}`} {
		if strings.Count(lines, want) != 1 {
			t.Errorf("the log has no line %s", want)
		}
	}
	if out := log.String() + lines; strings.Contains(out, "brt_") || strings.Contains(out, token[4:]) {
		t.Error("a token is in the log")
	}
}

// The switch counts at the next request, and only an Admin's password turns it on again.
func TestSharedToken(t *testing.T) {
	owner, api := accountsDB(t)
	base, stop := startAPI(t, api, nil)
	addPerson(t, owner, "root", true, "viewer", 1)
	admin, old := newBrowser(t, base).signIn("root"), script(t, base, "tok")
	ok := `{"on":true,"confirm":"` + goodPassword + `"}`

	old.want(200, "", "GET", "/v1/scans", "")
	old.want(200, `"tools"`, "POST", "/mcp", rpc("tools/list", "", ""))
	admin.want(200, `"shared_token":{"on":true,"last_used":"20`, "GET", "/v1/me", "")
	admin.want(400, "on must be true or false", "PUT", "/v1/shared-token", `{}`)
	admin.want(204, "", "PUT", "/v1/shared-token", `{"on":false}`)
	admin.want(204, "", "PUT", "/v1/shared-token", `{"on":false}`) // changes nothing
	old.want(401, "not signed in", "GET", "/v1/scans", "")
	old.want(401, "not signed in", "POST", "/mcp", rpc("tools/list", "", ""))
	admin.want(200, `"shared_token":{"on":false,`, "GET", "/v1/me", "")
	admin.want(403, "this needs your own password again", "PUT", "/v1/shared-token", `{"on":true}`)
	admin.want(403, "your password is wrong", "PUT", "/v1/shared-token", `{"on":true,"confirm":"wrong"}`)
	old.want(401, "not signed in", "GET", "/v1/scans", "")
	admin.want(204, "", "PUT", "/v1/shared-token", ok)
	old.want(200, "", "GET", "/v1/scans", "")
	lines := auditLines(t, owner)
	for i, l := range lines {
		if strings.Contains(l, "|shared_token.") {
			lines = lines[i:]
			break
		}
	}
	if got := strings.Join(lines, "\n"); got != "1|root|session|shared_token.off|shared token|{}\n1|root|session|shared_token.on|shared token|{}" {
		t.Errorf("log:\n%s", got)
	}
	stop()

	base, _ = startAPI(t, api, map[string]string{"BERITE_API_TOKEN": ""})
	admin.base = base
	admin.want(200, `"shared_token":{"on":false,`, "GET", "/v1/me", "") // on in the database, but there is none
	admin.want(409, "BERITE_API_TOKEN isn't set", "PUT", "/v1/shared-token", ok)
	admin.want(204, "", "PUT", "/v1/shared-token", `{"on":false}`)
	exec(t, owner, `UPDATE shared_token SET active = true`)
	base, _ = startAPI(t, api, map[string]string{"BERITE_API_TOKEN": "tok\n"}) // as a Secret may end
	script(t, base, "tok").want(200, "", "GET", "/v1/scans", "")
}

// Each account has its own 30 changes a minute.
func TestMCPLimitPerAccount(t *testing.T) {
	owner, api := accountsDB(t)
	base, _ := startAPI(t, api, nil)
	var agents []*browser
	for _, name := range []string{"efe", "ada"} {
		addPerson(t, owner, name, false, "member", 1)
		b := newBrowser(t, base).signIn(name)
		agents = append(agents, script(t, base, b.newToken(`{"name":"a"}`)), script(t, base, b.newToken(`{"name":"b"}`)))
	}
	cancel := rpc("tools/call", "cancel_scan", `{"id":999}`)
	for i := range 30 {
		agents[i%2].want(200, "not found", "POST", "/mcp", cancel)
	}
	agents[0].want(200, "rate limited", "POST", "/mcp", cancel)
	agents[1].want(200, "rate limited", "POST", "/mcp", cancel) // another token of the same account
	agents[2].want(200, "not found", "POST", "/mcp", cancel)
	script(t, base, "tok").want(200, "not found", "POST", "/mcp", cancel)
}

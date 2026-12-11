//go:build ignore

package main

import (
	"fmt"
	"net/http"

	"github.com/go-ldap/ldap/v3"
)

var conn *ldap.Conn

func find(w http.ResponseWriter, r *http.Request) {
	uid := r.FormValue("uid")
	// ruleid: berite.go.ldap-injection
	req := ldap.NewSearchRequest("ou=people,dc=example", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+uid+")", []string{"cn"}, nil)
	// ok: berite.go.ldap-injection
	req2 := ldap.NewSearchRequest("ou=people,dc=example", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, fmt.Sprintf("(uid=%s)", ldap.EscapeFilter(uid)), []string{"cn"}, nil)
	conn.Search(req)
	conn.Search(req2)
}

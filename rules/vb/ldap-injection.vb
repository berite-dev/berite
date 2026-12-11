' Test cases for berite.vb.ldap-injection (opengrep --test). AGPL-3.0, see LICENSE.
Imports System.DirectoryServices

Partial Class Directory
    Inherits System.Web.UI.Page

    Protected Sub Find_Click(sender As Object, e As EventArgs) Handles btnFind.Click
        Dim searcher As New DirectorySearcher(New DirectoryEntry("LDAP://dc.example.test"))
        ' ruleid: berite.vb.ldap-injection
        searcher.Filter = "(&(objectClass=user)(sAMAccountName=" & txtUser.Text & "))"
        ' ok: berite.vb.ldap-injection
        searcher.Filter = "(objectClass=group)"
    End Sub
End Class

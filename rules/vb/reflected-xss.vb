' Test cases for berite.vb.reflected-xss (opengrep --test). AGPL-3.0, see LICENSE.
Imports System.Web

Partial Class Search
    Inherits System.Web.UI.Page

    Protected Sub Page_Load(sender As Object, e As EventArgs) Handles Me.Load
        Dim q As String = Request.QueryString("q")
        ' ruleid: berite.vb.reflected-xss
        Response.Write("Results for " & q)
        ' ruleid: berite.vb.reflected-xss
        lblMessage.Text = "No results for " & q
        ' ok: berite.vb.reflected-xss
        lblMessage.Text = "No results for " & Server.HtmlEncode(q)
        ' ok: berite.vb.reflected-xss
        txtQuery.Text = q
        ' ok: berite.vb.reflected-xss
        lblDigest.Text = ComputeHash(q)
    End Sub
End Class

Public Class GreetController
    Inherits Controller

    Public Function Badge(label As String) As IHtmlString
        ' ruleid: berite.vb.reflected-xss
        Return New HtmlString("<span>" & label & "</span>")
    End Function
End Class

' Test cases for berite.vb.xpath-injection (opengrep --test). AGPL-3.0, see LICENSE.
Imports System.Xml

Partial Class Login
    Inherits System.Web.UI.Page

    Protected Sub Submit_Click(sender As Object, e As EventArgs) Handles btnSubmit.Click
        Dim doc As New XmlDocument()
        ' ruleid: berite.vb.xpath-injection
        Dim node = doc.SelectSingleNode("//user[name='" & txtUser.Text & "']")
        ' ok: berite.vb.xpath-injection
        Dim all = doc.SelectNodes("//user")
    End Sub
End Class

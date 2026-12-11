' Test cases for berite.vb.open-redirect (opengrep --test). AGPL-3.0, see LICENSE.

Public Class AccountController
    Inherits Controller

    Public Function Login(returnUrl As String) As ActionResult
        If Url.IsLocalUrl(returnUrl) Then
            ' ok: berite.vb.open-redirect
            Return Redirect(returnUrl)
        End If
        ' ruleid: berite.vb.open-redirect
        Return Redirect(returnUrl)
    End Function

    Public Function Help(page As String) As ActionResult
        ' ok: berite.vb.open-redirect
        Return Redirect("/help/" & page)
    End Function

    Public Function SetLanguage(returnUrl As String) As ActionResult
        If Not Url.IsLocalUrl(returnUrl) Then
            returnUrl = "/"
        End If
        ' ok: berite.vb.open-redirect
        Return Redirect(returnUrl)
    End Function
End Class

Partial Class Logout
    Inherits System.Web.UI.Page

    Protected Sub Page_Load(sender As Object, e As EventArgs) Handles Me.Load
        ' ruleid: berite.vb.open-redirect
        Response.Redirect(Request.QueryString("ReturnUrl"))
        ' ok: berite.vb.open-redirect
        Response.Redirect("~/Default.aspx?msg=" & Request.QueryString("msg"))
    End Sub
End Class

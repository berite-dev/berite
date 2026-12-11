' Test cases for berite.vb.cookie-insecure (opengrep --test). AGPL-3.0, see LICENSE.
Imports System.Web

Public Class Prefs
    Public Sub Legacy(user As String)
        ' ruleid: berite.vb.cookie-insecure
        Dim c As New HttpCookie("user", user)
        HttpContext.Current.Response.Cookies.Add(c)
        ' ok: berite.vb.cookie-insecure
        Dim d As New HttpCookie("session", user)
        d.HttpOnly = True
        d.Secure = True
        Dim f As New HttpCookie("theme", "dark") With {.HttpOnly = True}
        ' ruleid: berite.vb.cookie-insecure
        f.Secure = False
    End Sub

    Public Sub Configure(options As CookieAuthenticationOptions)
        ' ruleid: berite.vb.cookie-insecure
        options.Cookie.SecurePolicy = CookieSecurePolicy.None
    End Sub
End Class

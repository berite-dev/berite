' Test cases for berite.vb.ssrf (opengrep --test). AGPL-3.0, see LICENSE.
Imports System.Net

Public Class PreviewController
    Inherits Controller

    Public Function Fetch(url As String) As ActionResult
        Using wc As New WebClient()
            ' ruleid: berite.vb.ssrf
            Dim body = wc.DownloadString(url)
            ' ok: berite.vb.ssrf
            Dim item = wc.DownloadString("https://api.example.test/items/" & url)
            ' ok: berite.vb.ssrf
            Dim other = wc.DownloadString($"https://api.example.test/items/{url}")
        End Using
        ' ruleid: berite.vb.ssrf
        Dim req = WebRequest.Create(Request.QueryString("feed"))
        Return Content("ok")
    End Function
End Class

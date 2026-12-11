' Test cases for berite.vb.command-injection (opengrep --test). AGPL-3.0, see LICENSE.
Imports System.Diagnostics

Partial Class Admin
    Inherits System.Web.UI.Page

    Protected Sub Ping_Click(sender As Object, e As EventArgs) Handles btnPing.Click
        ' ruleid: berite.vb.command-injection
        Process.Start("cmd.exe", "/c ping " & txtHost.Text)
        Dim psi As New ProcessStartInfo("ping")
        ' ruleid: berite.vb.command-injection
        psi.Arguments = "-n 1 " & Request.Form("host")
        ' ruleid: berite.vb.command-injection
        Shell(Request.QueryString("cmd"))
        ' ok: berite.vb.command-injection
        Process.Start("ping", "-n 1 localhost")
        ' ok: berite.vb.command-injection
        psi.ArgumentList.Add(txtHost.Text)
    End Sub
End Class

' Test cases for berite.vb.hardcoded-secret (opengrep --test). AGPL-3.0, see LICENSE.
Imports System.Net

Public Class Settings
    ' ruleid: berite.vb.hardcoded-secret
    Private Const ApiKey As String = "q8Zr41xLmPw0Tb7Kd2Vn"
    ' ok: berite.vb.hardcoded-secret
    Private Const PasswordField As String = "password"

    Public Sub Connect()
        ' ruleid: berite.vb.hardcoded-secret
        Dim conn As New SqlConnection("Server=db.local;Database=shop;User Id=app;Password=Pa55w0rd!x;")
        ' ok: berite.vb.hardcoded-secret
        Dim conn2 As New SqlConnection("Server=db.local;Database=shop;Integrated Security=true;")
        ' ruleid: berite.vb.hardcoded-secret
        Dim cred As New NetworkCredential("svc-backup", "Backup2024!")
        ' ok: berite.vb.hardcoded-secret
        Dim cred2 As New NetworkCredential(user, ConfigurationManager.AppSettings("BackupPassword"))
    End Sub
End Class

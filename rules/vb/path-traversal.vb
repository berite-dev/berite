' Test cases for berite.vb.path-traversal (opengrep --test). AGPL-3.0, see LICENSE.
Imports System.IO

Public Class FilesController
    Inherits Controller

    Public Function Download(file As String) As ActionResult
        Dim p = Path.Combine("C:\files", file)
        ' ruleid: berite.vb.path-traversal
        Dim bytes = System.IO.File.ReadAllBytes(p)
        Dim safe = Path.Combine("C:\files", Path.GetFileName(file))
        ' ok: berite.vb.path-traversal
        Dim ok = System.IO.File.ReadAllBytes(safe)
        Return File(bytes, "application/octet-stream")
    End Function
End Class

Partial Class Viewer
    Inherits System.Web.UI.Page

    Protected Sub Page_Load(sender As Object, e As EventArgs) Handles Me.Load
        ' ruleid: berite.vb.path-traversal
        Response.TransmitFile(Server.MapPath("~/docs/" & Request.QueryString("doc")))
        ' ruleid: berite.vb.path-traversal
        Using fs As New FileStream("C:\uploads\" & txtName.Text, FileMode.Open)
        End Using
        ' ok: berite.vb.path-traversal
        Response.TransmitFile(Server.MapPath("~/docs/help.pdf"))
    End Sub
End Class

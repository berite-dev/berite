' Test cases for berite.vb.sql-injection (opengrep --test). AGPL-3.0, see LICENSE.
Imports System.Data.SqlClient

Public Class ShopController
    Inherits Controller

    Public Function Search(name As String, page As Integer) As ActionResult
        ' ruleid: berite.vb.sql-injection
        Dim cmd As New SqlCommand("SELECT * FROM items WHERE name = '" & name & "'", conn)
        ' ok: berite.vb.sql-injection
        Dim cmd2 As New SqlCommand("SELECT * FROM items WHERE name = @name", conn)
        cmd2.Parameters.AddWithValue("@name", name)
        ' ok: berite.vb.sql-injection
        cmd2.CommandText = "SELECT * FROM items ORDER BY id OFFSET " & page
        Return View()
    End Function
End Class

Partial Class Lookup
    Inherits System.Web.UI.Page

    Protected Sub btnFind_Click(sender As Object, e As EventArgs) Handles btnFind.Click
        Dim cmd As New SqlCommand()
        ' ruleid: berite.vb.sql-injection
        cmd.CommandText = "SELECT email FROM users WHERE name = '" & txtName.Text & "'"
        ' ruleid: berite.vb.sql-injection
        Dim da As New SqlDataAdapter("SELECT * FROM users WHERE id = " & Request.QueryString("id"), conn)
        Dim id As Integer = CInt(Request.QueryString("id"))
        ' ok: berite.vb.sql-injection
        Dim da2 As New SqlDataAdapter("SELECT * FROM users WHERE id = " & id, conn)
    End Sub
End Class

Public Class Report
    Public Sub Run(table As String)
        ' ok: berite.vb.sql-injection
        Dim cmd As New SqlCommand("SELECT * FROM " & table, conn)
    End Sub
End Class

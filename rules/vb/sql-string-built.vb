' Test cases for berite.vb.sql-string-built (opengrep --test). AGPL-3.0, see LICENSE.
Imports System.Data.SqlClient

Public Class CustomerStore
    Private Const TABLE_NAME As String = "customers"

    Public Function ByEmail(email As String) As DataSet
        Dim sql As String = "select * from CustomerLogin where email = '" & email & "'"
        ' ruleid: berite.vb.sql-string-built
        Dim da As New SqlDataAdapter(sql, connection)
        Return Fill(da)
    End Function

    Public Sub Rename(id As String, name As String)
        Dim cmd = connection.CreateCommand()
        ' ruleid: berite.vb.sql-string-built
        cmd.CommandText = String.Format("UPDATE items SET name = '{0}' WHERE id = {1}", name, id)
        ' ruleid: berite.vb.sql-string-built
        cmd.CommandText = $"DELETE FROM items WHERE owner = '{name}'"
    End Sub

    Public Sub Safe(name As String)
        Dim cmd = connection.CreateCommand()
        ' ok: berite.vb.sql-string-built
        cmd.CommandText = "SELECT * FROM items WHERE name = @name"
        ' ok: berite.vb.sql-string-built
        cmd.CommandText = "SELECT * FROM " & TABLE_NAME & " WHERE id = @id"
    End Sub

    Public Sub FromSettings(name As String)
        Dim cmd = connection.CreateCommand()
        ' ok: berite.vb.sql-string-built
        cmd.CommandText = $"DELETE FROM {cacheConfig.SchemaName}.{cacheConfig.TableName} WHERE Id LIKE @prefix"
        ' ok: berite.vb.sql-string-built
        cmd.CommandText = "SELECT * FROM items WHERE coll = " & settings.Collation
        ' ruleid: berite.vb.sql-string-built
        cmd.CommandText = $"SELECT * FROM {tableName} WHERE owner = '{name}'"
        Dim seq = $"SELECT nextval('{databaseName}_seq')"
        ' ok: berite.vb.sql-string-built
        cmd.CommandText = $"CREATE DATABASE {databaseName} WITH OWNER = '{name}'"
        ' the owner comes from the deployment settings
    End Sub
End Class

' request data is sql-injection's finding; a value from elsewhere in the same action is still this rule's
Public Class OwnerController
    Inherits Controller

    Public Function Find(owner As String) As ActionResult
        Dim fallback As String = Settings.DefaultOwner
        ' ok: berite.vb.sql-string-built
        Dim mine As New SqlCommand("SELECT * FROM orders WHERE owner = '" & owner & "'", conn)
        ' ruleid: berite.vb.sql-string-built
        Dim theirs As New SqlCommand("SELECT * FROM orders WHERE owner = '" & fallback & "'", conn)
        Dim cmd = conn.CreateCommand()
        ' ok: berite.vb.sql-string-built
        cmd.CommandText = $"DELETE FROM orders WHERE owner = '{owner}'"
        ' ruleid: berite.vb.sql-string-built
        cmd.CommandText = $"DELETE FROM orders WHERE owner = '{fallback}'"
        Return View()
    End Function
End Class

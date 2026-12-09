' Test cases for berite.vb.weak-hash-secret (opengrep --test). AGPL-3.0, see LICENSE.
Imports System.Security.Cryptography

Public Class Accounts
    Public Function HashPassword(value As String) As String
        ' ruleid: berite.vb.weak-hash-secret
        Using md5Hash = MD5.Create()
            Return Convert.ToBase64String(md5Hash.ComputeHash(Encoding.UTF8.GetBytes(value)))
        End Using
    End Function

    Public Sub Store(user As String, password As String)
        ' ruleid: berite.vb.weak-hash-secret
        Dim sha As New SHA1Managed()
    End Sub

    Public Function ETag(body As Byte()) As String
        ' ok: berite.vb.weak-hash-secret
        Using md5Hash = MD5.Create()
            Return Convert.ToBase64String(md5Hash.ComputeHash(body))
        End Using
    End Function
End Class

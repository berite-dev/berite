' Test cases for berite.vb.insecure-random (opengrep --test). AGPL-3.0, see LICENSE.
Imports System.Security.Cryptography

Public Class Tokens
    Private Shared ReadOnly _random As New Random()

    Public Sub Reset(user As User)
        ' ruleid: berite.vb.insecure-random
        user.ResetCode = _random.Next(100000, 999999).ToString()
        ' ok: berite.vb.insecure-random
        user.ResetCode = RandomNumberGenerator.GetInt32(100000, 999999).ToString()
        Dim rng = RandomNumberGenerator.Create()
        Dim bytes(31) As Byte
        ' ok: berite.vb.insecure-random
        user.ApiToken = Convert.ToBase64String(rng.GetBytes(bytes))
    End Sub

    Public Function GeneratePassword(length As Integer) As String
        Dim sb As New StringBuilder()
        For i = 1 To length
            ' ruleid: berite.vb.insecure-random
            sb.Append(Chr(65 + CInt(Rnd() * 25)))
        Next
        Return sb.ToString()
    End Function

    Public Function PickDelay() As Integer
        ' ok: berite.vb.insecure-random
        Dim delay = New Random().Next(10, 50)
        Return delay
    End Function
End Class

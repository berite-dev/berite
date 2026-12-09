' Test cases for berite.vb.weak-cipher (opengrep --test). AGPL-3.0, see LICENSE.
Imports System.Security.Cryptography

Public Class Vault
    Public Sub Old()
        ' ruleid: berite.vb.weak-cipher
        Dim des As New DESCryptoServiceProvider()
        ' ruleid: berite.vb.weak-cipher
        Dim tdes = TripleDES.Create()
        Dim aes As Aes = Aes.Create()
        ' ruleid: berite.vb.weak-cipher
        aes.Mode = CipherMode.ECB
        ' ok: berite.vb.weak-cipher
        aes.Mode = CipherMode.CBC
    End Sub
End Class

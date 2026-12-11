' Test cases for berite.vb.tls-verify-disabled (opengrep --test). AGPL-3.0, see LICENSE.
Imports System.Net
Imports System.Net.Security

Public Class Clients
    Public Sub Setup()
        ' ruleid: berite.vb.tls-verify-disabled
        ServicePointManager.ServerCertificateValidationCallback = Function(s, c, ch, e) True
        ' ruleid: berite.vb.tls-verify-disabled
        ServicePointManager.ServerCertificateValidationCallback = AddressOf AcceptAll
        Dim handler As New HttpClientHandler()
        ' ok: berite.vb.tls-verify-disabled
        handler.ServerCertificateCustomValidationCallback = Function(m, c, ch, e) e = SslPolicyErrors.None
        ' ok: berite.vb.tls-verify-disabled
        ServicePointManager.ServerCertificateValidationCallback = AddressOf CheckPinned
    End Sub

    Private Function AcceptAll(sender As Object, cert As X509Certificate, chain As X509Chain, errors As SslPolicyErrors) As Boolean
        Return True
    End Function

    Private Function CheckPinned(sender As Object, cert As X509Certificate, chain As X509Chain, errors As SslPolicyErrors) As Boolean
        Return cert.GetCertHashString() = PinnedHash
    End Function
End Class

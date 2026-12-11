' Test cases for berite.vb.unsafe-deserialization (opengrep --test). AGPL-3.0, see LICENSE.
Imports System.Runtime.Serialization.Formatters.Binary

Public Class SessionStore
    Public Function Load(s As Stream) As Object
        Dim f As New BinaryFormatter()
        ' ruleid: berite.vb.unsafe-deserialization
        Return f.Deserialize(s)
    End Function

    Public Function Load2(data As String) As Object
        Dim los = New LosFormatter()
        ' ruleid: berite.vb.unsafe-deserialization
        Return los.Deserialize(data)
    End Function

    Public Function Save(value As Object) As Byte()
        Dim ms As New MemoryStream()
        Dim bf As New BinaryFormatter()
        ' ok: berite.vb.unsafe-deserialization
        bf.Serialize(ms, value)
        Return ms.ToArray()
    End Function
End Class

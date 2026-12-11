' Test cases for berite.vb.json-type-name-handling (opengrep --test). AGPL-3.0, see LICENSE.
Imports Newtonsoft.Json

Public Class Messages
    Public Function Read(json As String) As Object
        ' ruleid: berite.vb.json-type-name-handling
        Dim settings As New JsonSerializerSettings With {.TypeNameHandling = TypeNameHandling.All}
        Dim s2 As New JsonSerializerSettings()
        ' ruleid: berite.vb.json-type-name-handling
        s2.TypeNameHandling = TypeNameHandling.Auto
        ' ok: berite.vb.json-type-name-handling
        Dim s3 As New JsonSerializerSettings With {.TypeNameHandling = TypeNameHandling.None}
        ' ok: berite.vb.json-type-name-handling
        Dim s4 As New JsonSerializerSettings With {.TypeNameHandling = TypeNameHandling.Auto, .SerializationBinder = New KnownTypesBinder()}
        Return JsonConvert.DeserializeObject(json, settings)
    End Function
End Class

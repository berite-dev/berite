' Test cases for berite.vb.xxe (opengrep --test). AGPL-3.0, see LICENSE.
Imports System.Xml

Public Class Importer
    Public Function Load(input As Stream) As XmlDocument
        Dim doc As New XmlDocument()
        ' ruleid: berite.vb.xxe
        doc.XmlResolver = New XmlUrlResolver()
        Dim settings As New XmlReaderSettings()
        ' ruleid: berite.vb.xxe
        settings.DtdProcessing = DtdProcessing.Parse
        ' ok: berite.vb.xxe
        settings.DtdProcessing = DtdProcessing.Prohibit
        ' ok: berite.vb.xxe
        doc.XmlResolver = Nothing
        Return doc
    End Function
End Class

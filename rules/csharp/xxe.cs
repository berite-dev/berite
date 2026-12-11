// Test cases for berite.csharp.xxe (opengrep --test). AGPL-3.0, see LICENSE.
using System.Xml;

public class Importer
{
    public XmlDocument Load(Stream input)
    {
        var doc = new XmlDocument();
        // ruleid: berite.csharp.xxe
        doc.XmlResolver = new XmlUrlResolver();
        doc.Load(input);
        return doc;
    }

    public XmlReader Reader(Stream input)
    {
        // ruleid: berite.csharp.xxe
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };
        var old = new XmlReaderSettings();
        // ruleid: berite.csharp.xxe
        old.ProhibitDtd = false;
        return XmlReader.Create(input, settings);
    }

    public XmlReader Safe(Stream input)
    {
        // ok: berite.csharp.xxe
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
        // ok: berite.csharp.xxe
        var withDtd = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse, XmlResolver = null };
        var doc = new XmlDocument();
        // ok: berite.csharp.xxe
        doc.XmlResolver = null;
        return XmlReader.Create(input, settings);
    }
}

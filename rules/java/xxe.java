// Test cases for berite.java.xxe (opengrep --test). AGPL-3.0, see LICENSE.
package demo;

import javax.xml.XMLConstants;
import javax.xml.parsers.*;
import javax.xml.stream.XMLInputFactory;
import javax.xml.transform.TransformerFactory;

class Xml {
    private static final DocumentBuilderFactory SHARED = DocumentBuilderFactory.newInstance();

    Document parse(InputStream in) throws Exception {
        // ruleid: berite.java.xxe
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        return dbf.newDocumentBuilder().parse(in);
    }

    Document parseSafe(InputStream in) throws Exception {
        // ok: berite.java.xxe
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return dbf.newDocumentBuilder().parse(in);
    }

    void sax(InputStream in, DefaultHandler h) throws Exception {
        // ruleid: berite.java.xxe
        SAXParserFactory.newInstance().newSAXParser().parse(in, h);
    }

    void stax(InputStream in) throws Exception {
        // ruleid: berite.java.xxe
        XMLInputFactory f = XMLInputFactory.newFactory();
        f.createXMLStreamReader(in);
    }

    void staxSafe(InputStream in) throws Exception {
        // ok: berite.java.xxe
        XMLInputFactory f = XMLInputFactory.newFactory();
        f.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        f.createXMLStreamReader(in);
    }

    void xslt(Source xsl) throws Exception {
        // ok: berite.java.xxe
        TransformerFactory tf = TransformerFactory.newInstance();
        tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        tf.newTransformer(xsl);
    }

    Document dom4j(String xml) throws Exception {
        // ruleid: berite.java.xxe
        return DocumentHelper.parseText(xml);
    }

    Document reader(InputStream in) throws Exception {
        // ruleid: berite.java.xxe
        SAXReader reader = new SAXReader();
        return reader.read(in);
    }

    Document helper(InputStream in) throws Exception {
        // ok: berite.java.xxe
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        setFeature(dbf, "http://apache.org/xml/features/disallow-doctype-decl", true);
        return dbf.newDocumentBuilder().parse(in);
    }

    Document own(Object model) throws Exception {
        String xml = XSTREAM.toXML(model);
        // ok: berite.java.xxe
        return new SAXReader().read(new StringReader(xml));
    }
}

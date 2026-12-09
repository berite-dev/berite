// Test cases for berite.kotlin.xxe (opengrep --test). AGPL-3.0, see LICENSE.
package demo

import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.stream.XMLInputFactory

class Xml {
    fun parse(input: InputStream): Document {
        // ruleid: berite.kotlin.xxe
        val dbf = DocumentBuilderFactory.newInstance()
        return dbf.newDocumentBuilder().parse(input)
    }

    fun parseSafe(input: InputStream): Document {
        // ok: berite.kotlin.xxe
        val dbf = DocumentBuilderFactory.newInstance()
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        return dbf.newDocumentBuilder().parse(input)
    }

    fun stax(input: InputStream) {
        // ruleid: berite.kotlin.xxe
        val f = XMLInputFactory.newFactory()
        f.createXMLStreamReader(input)
    }

    fun staxSafe(input: InputStream) {
        // ok: berite.kotlin.xxe
        val f = XMLInputFactory.newFactory()
        f.setProperty(XMLInputFactory.SUPPORT_DTD, false)
        f.createXMLStreamReader(input)
    }
}

import xml.sax
from xml.sax.handler import feature_external_ges

from lxml import etree


def parse(data):
    # ruleid: berite.python.xxe
    parser = etree.XMLParser(resolve_entities=True)
    # ruleid: berite.python.xxe
    parser2 = etree.XMLParser(no_network=False, recover=True)
    # ok: berite.python.xxe
    parser3 = etree.XMLParser(resolve_entities=False, no_network=True)
    sax = xml.sax.make_parser()
    # ruleid: berite.python.xxe
    sax.setFeature(feature_external_ges, True)
    # ok: berite.python.xxe
    sax.setFeature(feature_external_ges, False)
    return etree.fromstring(data, parser), parser2, parser3

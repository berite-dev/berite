<?php
// Test cases for berite.php.xxe (opengrep --test). AGPL-3.0, see LICENSE.

$xml = file_get_contents('php://input');
// ruleid: berite.php.xxe
$doc = simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NOENT);
$dom = new DOMDocument();
// ruleid: berite.php.xxe
$dom->loadXML($xml, LIBXML_NOENT | LIBXML_DTDLOAD);
// ruleid: berite.php.xxe
$dom->load('upload.xml', LIBXML_NONET | LIBXML_DTDLOAD);
// ruleid: berite.php.xxe
libxml_disable_entity_loader(false);
$reader = new XMLReader();
// ruleid: berite.php.xxe
$reader->setParserProperty(XMLReader::SUBST_ENTITIES, true);
// ruleid: berite.php.xxe
$dom->substituteEntities = true;

// ok: berite.php.xxe
$doc = simplexml_load_string($xml);
// ok: berite.php.xxe
$dom->loadXML($xml, LIBXML_NONET);
// ok: berite.php.xxe
libxml_disable_entity_loader(true);
// ok: berite.php.xxe
$reader->setParserProperty(XMLReader::VALIDATE, false);

<?php
// Test cases for berite.php.xpath-injection (opengrep --test). AGPL-3.0, see LICENSE.

$doc = new DOMDocument();
$doc->load('users.xml');
$xpath = new DOMXPath($doc);
$login = $_POST['login'];
// ruleid: berite.php.xpath-injection
$nodes = $xpath->query("//user[login/text()='" . $login . "']");
// ruleid: berite.php.xpath-injection
$count = $xpath->evaluate("count(//user[@role='{$_GET['role']}'])");
$sx = simplexml_load_file('users.xml');
// ruleid: berite.php.xpath-injection
$found = $sx->xpath('//user[@name="' . $_GET['name'] . '"]');

// ok: berite.php.xpath-injection
$nodes = $xpath->query('//user');
// ok: berite.php.xpath-injection
$nodes = $xpath->query('//user[@id=' . (int) $_GET['id'] . ']');
// ok: berite.php.xpath-injection
$rows = $pdo->query('SELECT 1');

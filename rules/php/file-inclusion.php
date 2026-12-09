<?php
// Test cases for berite.php.file-inclusion (opengrep --test). AGPL-3.0, see LICENSE.

$file = $_GET['page'];
// ruleid: berite.php.file-inclusion
include($file);
// ruleid: berite.php.file-inclusion
require_once 'lang/' . $_COOKIE['lang'] . '.php';
// ruleid: berite.php.file-inclusion
include_once __DIR__ . "/templates/{$_REQUEST['tpl']}";

$pages = ['home' => 'home.php', 'about' => 'about.php'];
// ok: berite.php.file-inclusion
include $pages['home'];
// ok: berite.php.file-inclusion
require __DIR__ . '/config.php';
// ok: berite.php.file-inclusion
include 'pages/' . (int) $_GET['n'] . '.php';
// ok: berite.php.file-inclusion
require_once $pluginFile;

function view(Request $request)
{
    // ruleid: berite.php.file-inclusion
    require resource_path('views/' . $request->input('view') . '.php');
}

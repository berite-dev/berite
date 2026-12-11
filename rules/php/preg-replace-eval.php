<?php
// Test cases for berite.php.preg-replace-eval (opengrep --test). AGPL-3.0, see LICENSE.

// ruleid: berite.php.preg-replace-eval
$html = preg_replace('/\[b\](.*?)\[\/b\]/e', '"<b>" . strtoupper("$1") . "</b>"', $text);
// ruleid: berite.php.preg-replace-eval
$out = preg_replace("#\{(\w+)\}#ie", '$vars["$1"]', $tpl);
// ruleid: berite.php.preg-replace-eval
$out = preg_replace('{x(\d+)}e', 'chr($1)', $s);

// ok: berite.php.preg-replace-eval
$html = preg_replace_callback('/\[b\](.*?)\[\/b\]/', fn ($m) => '<b>' . strtoupper($m[1]) . '</b>', $text);
// ok: berite.php.preg-replace-eval
$out = preg_replace('/\s+/i', ' ', $s);
// ok: berite.php.preg-replace-eval
$out = preg_replace('/date/', 'time', $s);
// ok: berite.php.preg-replace-eval
$out = preg_replace('#/page/(\d+)#', '/p/$1', $url);

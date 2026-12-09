<?php
// Test cases for berite.php.code-injection (opengrep --test). AGPL-3.0, see LICENSE.

$code = $_POST['code'];
// ruleid: berite.php.code-injection
eval($code);
// ruleid: berite.php.code-injection
eval('$x = ' . $_GET['expr'] . ';');
// ruleid: berite.php.code-injection
assert("strlen('" . $_GET['s'] . "') > 0");
// ruleid: berite.php.code-injection
$f = create_function('$a', 'return ' . $_GET['f'] . ';');
// ruleid: berite.php.code-injection
call_user_func($_GET['callback'], $data);
// ruleid: berite.php.code-injection
$_GET['fn']($data);
$action = $_REQUEST['action'];
// ruleid: berite.php.code-injection
$controller->$action();
$cls = $_GET['type'];
// ruleid: berite.php.code-injection
$obj = new $cls();
// ruleid: berite.php.code-injection
$out = preg_replace($_GET['pattern'], $_GET['replacement'], $text);

// ok: berite.php.code-injection
eval('return 1 + 1;');
// ok: berite.php.code-injection
call_user_func('strtoupper', $_GET['name']);
// ok: berite.php.code-injection
$out = preg_replace('/' . preg_quote($_GET['word'], '/') . '/', '*', $text);
// ok: berite.php.code-injection
$out = preg_replace('/\s+/', ' ', $_GET['text']);
// ok: berite.php.code-injection
array_map('trim', $_POST['tags']);
// ok: berite.php.code-injection
$controller->index($action);
$method = 'getBuilderFor' . ucfirst($_GET['type']) . 'ByUser';
// ok: berite.php.code-injection
$repo->$method($userId);
// ok: berite.php.code-injection
strtoupper($_GET['name']);

function handle(Request $request)
{
    $handlers = ['list' => 'listItems', 'show' => 'showItem'];
    $name = $request->input('handler');
    // ruleid: berite.php.code-injection
    return call_user_func([$this, $name]);
}

<?php
// Test cases for berite.php.eval-dynamic (opengrep --test). AGPL-3.0, see LICENSE.

function calc($expr, $code)
{
    // ruleid: berite.php.eval-dynamic
    eval('return ' . $expr . ';');
    // ruleid: berite.php.eval-dynamic
    eval($code);
    // ruleid: berite.php.eval-dynamic
    $f = create_function('$a', $code);
    // ruleid: berite.php.eval-dynamic
    assert("is_int($expr)");

    // ok: berite.php.eval-dynamic
    eval('return 42;');
    // ok: berite.php.eval-dynamic
    $f = create_function('$a', 'return $a * 2;');
    // ok: berite.php.eval-dynamic
    assert($expr > 0);
    // ok: berite.php.eval-dynamic
    $f = fn ($a) => $a * 2;
}

// request data is code-injection's finding; a value from elsewhere in the same function is still this rule's
function run_rule()
{
    $rule = stored_rule();
    // ok: berite.php.eval-dynamic
    eval('return ' . $_GET['expr'] . ';');
    // ruleid: berite.php.eval-dynamic
    eval('return ' . $rule . ';');
}

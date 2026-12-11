<?hh

function calc(): void {
  $expr = $_POST['expr'];
  // ruleid: berite.hack.code-injection
  eval('return '.$expr.';');
  // ruleid: berite.hack.code-injection
  $f = create_function('$x', 'return $x '.$_GET['op'].' 2;');
  // ok: berite.hack.code-injection
  eval('return 1 + 2;');
  $n = (int)$expr;
  // ok: berite.hack.code-injection
  eval('return '.$n.';');
}

function local_code(string $code): void {
  // ok: berite.hack.code-injection
  eval($code);
}

async function find_user(AsyncMysqlConnection $conn): Awaitable<void> {
  $name = $_GET['name'];
  // ruleid: berite.hack.sql-injection
  $r = await $conn->query("SELECT * FROM users WHERE name = '".$name."'");
  // ruleid: berite.hack.sql-injection
  $r = await $conn->queryf('SELECT * FROM users WHERE name = \''.$name.'\' AND id = %d', 4);
  // ok: berite.hack.sql-injection
  $r = await $conn->queryf('SELECT * FROM users WHERE name = %s', $name);
  // ok: berite.hack.sql-injection
  $r = await $conn->query('SELECT * FROM users WHERE name = '.$conn->escapeString($name));
  $id = (int)$_GET['id'];
  // ok: berite.hack.sql-injection
  $r = await $conn->query('SELECT * FROM users WHERE id = '.$id);
}

function legacy(mysqli $link, ServerRequestInterface $request): void {
  $body = $request->getParsedBody();
  // ruleid: berite.hack.sql-injection
  mysqli_query($link, 'DELETE FROM posts WHERE slug = "'.$body['slug'].'"');
  // ok: berite.hack.sql-injection
  mysqli_query($link, 'DELETE FROM posts WHERE draft = 1');
}

async function report(AsyncMysqlConnection $conn, string $table): Awaitable<void> {
  // ok: berite.hack.sql-injection
  await $conn->query('SELECT COUNT(*) FROM '.$table);
}

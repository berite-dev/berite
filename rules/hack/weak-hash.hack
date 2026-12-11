function store_user(string $name, string $password): void {
  // ruleid: berite.hack.weak-hash
  $h = md5($password);
  // ruleid: berite.hack.weak-hash
  $h2 = \sha1($password.$name);
  // ruleid: berite.hack.weak-hash
  $h3 = hash('md5', $user->password);
  // ok: berite.hack.weak-hash
  $good = password_hash($password, PASSWORD_DEFAULT);
  // ok: berite.hack.weak-hash
  $etag = md5($name);
  // ok: berite.hack.weak-hash
  $mac = hash('sha256', $password);
}

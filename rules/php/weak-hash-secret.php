<?php
// Test cases for berite.php.weak-hash-secret (opengrep --test). AGPL-3.0, see LICENSE.

$pass = $_POST['password'];
// ruleid: berite.php.weak-hash-secret
$pass = md5($pass);
// ruleid: berite.php.weak-hash-secret
$hash = sha1($salt . $password);
// ruleid: berite.php.weak-hash-secret
$stored = hash('md5', $user->password);
// ruleid: berite.php.weak-hash-secret
$check = md5($_POST['password_new']);

// ok: berite.php.weak-hash-secret
$hash = password_hash($password, PASSWORD_DEFAULT);
// ok: berite.php.weak-hash-secret
$etag = md5($content);
// ok: berite.php.weak-hash-secret
$key = sha1($file->path);
// ok: berite.php.weak-hash-secret
$digest = hash('sha256', $password . $pepper);
// ok: berite.php.weak-hash-secret
$cacheKey = md5(json_encode($params));

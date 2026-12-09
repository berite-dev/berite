<?php
// Test cases for berite.php.cookie-insecure (opengrep --test). AGPL-3.0, see LICENSE.

// ruleid: berite.php.cookie-insecure
setcookie('dvwaSession', $cookie_value);
// ruleid: berite.php.cookie-insecure
setcookie('remember_token', $token, time() + 3600, '/', '', true);
// ruleid: berite.php.cookie-insecure
setcookie('prefs', $value, time() + 3600, '/', '', true, false);
// ruleid: berite.php.cookie-insecure
setcookie('auth', $jwt, ['expires' => 0, 'httponly' => false]);
// ruleid: berite.php.cookie-insecure
ini_set('session.cookie_httponly', '0');
// ruleid: berite.php.cookie-insecure
session_set_cookie_params(0, '/', '', false, true);

// ok: berite.php.cookie-insecure
setcookie('sessionid', $id, ['expires' => 0, 'httponly' => true, 'secure' => true, 'samesite' => 'Lax']);
// ok: berite.php.cookie-insecure
setcookie('theme', 'dark');
// ok: berite.php.cookie-insecure
setcookie('auth', $jwt, time() + 3600, '/', '', true, true);
// ok: berite.php.cookie-insecure
ini_set('session.cookie_httponly', '1');

// ruleid: berite.php.cookie-insecure
return ['lifetime' => 120, 'http_only' => false];

$session = [
    'lifetime' => 120,
    // ruleid: berite.php.cookie-insecure
    'http_only' => false,
];

<?php
// Test cases for berite.php.insecure-random (opengrep --test). AGPL-3.0, see LICENSE.

// ruleid: berite.php.insecure-random
$token = md5(uniqid(mt_rand(), true));
// ruleid: berite.php.insecure-random
$cookieValue = setcookie('dvwaSession', mt_rand());
// ruleid: berite.php.insecure-random
$_SESSION['csrf_token'] = sha1(time() . rand());
// ruleid: berite.php.insecure-random
$user->reset_token = str_shuffle('abcdefghijklmnopqrstuvwxyz0123456789');
// ruleid: berite.php.insecure-random
$data = ['name' => $name, 'api_key' => uniqid()];

function generateToken()
{
    // ruleid: berite.php.insecure-random
    return substr(md5(rand()), 0, 16);
}

// ok: berite.php.insecure-random
$token = bin2hex(random_bytes(32));
// ok: berite.php.insecure-random
$color = $colors[array_rand($colors)];
// ok: berite.php.insecure-random
$delay = mt_rand(100, 500);
// ok: berite.php.insecure-random
$tokenLength = 32;

function pickColor()
{
    // ok: berite.php.insecure-random
    return mt_rand(0, 255);
}

<?php
// Test cases for berite.php.weak-cipher (opengrep --test). AGPL-3.0, see LICENSE.

// ruleid: berite.php.weak-cipher
$c = openssl_encrypt($data, 'des-ede3-cbc', $key, 0, $iv);
// ruleid: berite.php.weak-cipher
$c = openssl_encrypt($data, 'AES-128-ECB', $key);
// ruleid: berite.php.weak-cipher
$p = openssl_decrypt($c, 'rc4', $key);
// ruleid: berite.php.weak-cipher
$c = mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $key, $data, MCRYPT_MODE_CBC, $iv);

// ok: berite.php.weak-cipher
$c = openssl_encrypt($data, 'aes-256-gcm', $key, 0, $iv, $tag);
// ok: berite.php.weak-cipher
$c = sodium_crypto_secretbox($data, $nonce, $key);
// ok: berite.php.weak-cipher
$c = openssl_encrypt($data, $this->cipher, $key, 0, $iv);

<?php
// Test cases for berite.php.hardcoded-secret (opengrep --test). AGPL-3.0, see LICENSE.

// ruleid: berite.php.hardcoded-secret
$db_password = 'Sup3rS3cretPw!';
// ruleid: berite.php.hardcoded-secret
define('STRIPE_API_KEY', 'skl1v3ABCDEF0123456789');
// ruleid: berite.php.hardcoded-secret
$config = ['host' => 'db', 'password' => 'p4ssw0rd2024'];
// ruleid: berite.php.hardcoded-secret
$key = env('APP_KEY', 'AbAZchsay4uBTU33RubBzLKw203yqSqr');

class Settings
{
    // ruleid: berite.php.hardcoded-secret
    const JWT_SECRET = 'hJ8kq2Lx9Zp4Vw7T';
}

return [
    'name' => 'app',
    // ruleid: berite.php.hardcoded-secret
    'key' => env('APP_KEY', 'SomeRandomString12345678'),
    'mail' => [
        'host' => 'smtp.example.com',
        // ruleid: berite.php.hardcoded-secret
        'password' => 'Mailp4ssword2024',
    ],
];

// ok: berite.php.hardcoded-secret
$db_password = getenv('DB_PASSWORD');
// ok: berite.php.hardcoded-secret
$config = ['password' => env('DB_PASSWORD', '')];
// ok: berite.php.hardcoded-secret
$rules = ['password' => 'required|string|min:8'];
// ok: berite.php.hardcoded-secret
$lang = ['password' => 'Passwords must be at least eight characters.'];
// ok: berite.php.hardcoded-secret
$fields = ['password' => 'auth.password_field'];
// ok: berite.php.hardcoded-secret
$api_key = 'your-api-key-here';
// ok: berite.php.hardcoded-secret
$passwordField = 'password_confirmation';
// ok: berite.php.hardcoded-secret
$username = 'administrator';
// ok: berite.php.hardcoded-secret
const SETUP_SECRET_SESSION_KEY = 'mfa-setup-totp-secret';
// ok: berite.php.hardcoded-secret
$casts = ['two_factor_secret' => 'encrypted', 'password' => 'hashed'];
// ok: berite.php.hardcoded-secret
$db = ['password' => env('DB_PASSWORD', 'postgres')];

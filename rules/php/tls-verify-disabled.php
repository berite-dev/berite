<?php
// Test cases for berite.php.tls-verify-disabled (opengrep --test). AGPL-3.0, see LICENSE.

// ruleid: berite.php.tls-verify-disabled
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
// ruleid: berite.php.tls-verify-disabled
curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);
// ruleid: berite.php.tls-verify-disabled
curl_setopt_array($ch, [CURLOPT_URL => $url, CURLOPT_SSL_VERIFYPEER => false]);
// ruleid: berite.php.tls-verify-disabled
$ctx = stream_context_create(['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]]);
// ruleid: berite.php.tls-verify-disabled
$client = new \GuzzleHttp\Client(['base_uri' => $base, 'verify' => false]);
// ruleid: berite.php.tls-verify-disabled
$res = Http::withoutVerifying()->get($url);
// ruleid: berite.php.tls-verify-disabled
$client = HttpClient::create(['verify_peer' => false]);
$client = new \GuzzleHttp\Client([
    'base_uri' => $base,
    // ruleid: berite.php.tls-verify-disabled
    'verify' => false,
]);

// ok: berite.php.tls-verify-disabled
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
// ok: berite.php.tls-verify-disabled
curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
// ok: berite.php.tls-verify-disabled
$client = new \GuzzleHttp\Client(['verify' => '/etc/ssl/private-ca.pem']);
// ok: berite.php.tls-verify-disabled
$ctx = stream_context_create(['ssl' => ['verify_peer' => true, 'cafile' => '/etc/ssl/ca.pem']]);

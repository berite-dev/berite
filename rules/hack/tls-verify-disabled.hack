function fetch(string $url): string {
  $ch = curl_init($url);
  // ruleid: berite.hack.tls-verify-disabled
  curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
  // ruleid: berite.hack.tls-verify-disabled
  curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);
  // ok: berite.hack.tls-verify-disabled
  curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
  // ok: berite.hack.tls-verify-disabled
  curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
  curl_setopt_array($ch, dict[
    CURLOPT_RETURNTRANSFER => true,
    // ruleid: berite.hack.tls-verify-disabled
    CURLOPT_SSL_VERIFYPEER => false,
    // ok: berite.hack.tls-verify-disabled
    CURLOPT_CAINFO => '/etc/ssl/private-ca.pem',
  ]);
  return (string)curl_exec($ch);
}

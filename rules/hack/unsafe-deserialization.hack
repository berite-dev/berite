function load_prefs(ServerRequestInterface $request): void {
  $cookies = $request->getCookieParams();
  // ruleid: berite.hack.unsafe-deserialization
  $prefs = unserialize($cookies['prefs']);
  // ruleid: berite.hack.unsafe-deserialization
  $cart = fb_unserialize(\base64_decode($_COOKIE['cart']), inout $ok);
  // ok: berite.hack.unsafe-deserialization
  $safe = unserialize($cookies['prefs'], dict['allowed_classes' => false]);
  // ok: berite.hack.unsafe-deserialization
  $json = \json_decode($cookies['prefs'], true);
}

function from_cache(string $blob): void {
  // ok: berite.hack.unsafe-deserialization
  $v = unserialize($blob);
}

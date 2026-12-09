<?php
// Test cases for berite.php.unsafe-deserialization (opengrep --test). AGPL-3.0, see LICENSE.

// ruleid: berite.php.unsafe-deserialization
$prefs = unserialize($_COOKIE['prefs']);
$raw = base64_decode($_POST['state']);
// ruleid: berite.php.unsafe-deserialization
$state = unserialize($raw);
// ruleid: berite.php.unsafe-deserialization
$cart = unserialize(file_get_contents('php://input'), ['allowed_classes' => true]);

// ok: berite.php.unsafe-deserialization
$prefs = unserialize($_COOKIE['prefs'], ['allowed_classes' => false]);
// ok: berite.php.unsafe-deserialization
$state = unserialize($raw, ['allowed_classes' => [Money::class]]);
// ok: berite.php.unsafe-deserialization
$prefs = json_decode($_COOKIE['prefs'], true);
// ok: berite.php.unsafe-deserialization
$cached = unserialize($cache->get('key'));

class ImportController extends Controller
{
    public function import(Request $request)
    {
        // ruleid: berite.php.unsafe-deserialization
        $data = unserialize($request->getContent());
        return $data;
    }
}

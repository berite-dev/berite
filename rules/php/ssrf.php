<?php
// Test cases for berite.php.ssrf (opengrep --test). AGPL-3.0, see LICENSE.

$url = $_GET['url'];
// ruleid: berite.php.ssrf
$ch = curl_init($url);
// ruleid: berite.php.ssrf
curl_setopt($ch, CURLOPT_URL, $_POST['target']);
// ruleid: berite.php.ssrf
$page = file_get_contents('http://' . $_GET['host'] . '/status');
// ruleid: berite.php.ssrf
$page = file_get_contents("https://{$_GET['host']}/status");
// ruleid: berite.php.ssrf
$headers = get_headers($url);

// ok: berite.php.ssrf
$ch = curl_init('https://api.example.com/items/' . $_GET['id']);
// ok: berite.php.ssrf
curl_setopt($ch, CURLOPT_URL, "https://api.example.com/search?q=" . urlencode($_GET['q']));
// ok: berite.php.ssrf
$page = file_get_contents("https://api.example.com/users/{$_GET['id']}");
// ok: berite.php.ssrf
$ch = curl_init($configuredUrl);

class WebhookController extends Controller
{
    public function ping(Request $request, \GuzzleHttp\Client $client)
    {
        // ruleid: berite.php.ssrf
        Http::get($request->input('callback'));
        // ruleid: berite.php.ssrf
        Http::withHeaders(['X-A' => 'b'])->post($request->webhook_url, ['ok' => true]);
        // ruleid: berite.php.ssrf
        $client->request('GET', $request->query('feed'));
        // ruleid: berite.php.ssrf
        $this->httpClient->request('POST', $request->get('url'));
        // ok: berite.php.ssrf
        Http::get('https://api.example.com/users/' . $request->input('id'));
        // ok: berite.php.ssrf
        $client->get('https://api.example.com/feed', ['query' => ['q' => $request->query('q')]]);
    }
}

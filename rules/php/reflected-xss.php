<?php
// Test cases for berite.php.reflected-xss (opengrep --test). AGPL-3.0, see LICENSE.

$name = $_GET['name'];
// ruleid: berite.php.reflected-xss
echo "<pre>Hello " . $name . "</pre>";
// ruleid: berite.php.reflected-xss
print("Search: {$_GET['q']}");
// ruleid: berite.php.reflected-xss
printf('<p>%s</p>', $_POST['comment']);
// ruleid: berite.php.reflected-xss
die("Unknown page: " . $_SERVER['REQUEST_URI']);
// ruleid: berite.php.reflected-xss
echo '<form action="', $_SERVER['PHP_SELF'], '">';

// ok: berite.php.reflected-xss
echo "<pre>Hello " . htmlspecialchars($name, ENT_QUOTES, 'UTF-8') . "</pre>";
// ok: berite.php.reflected-xss
echo "Page " . (int) $_GET['page'];
// ok: berite.php.reflected-xss
echo $_SERVER['DOCUMENT_ROOT'];
// ok: berite.php.reflected-xss
echo "Hello, world";
// ok: berite.php.reflected-xss
printf('<p>%d items</p>', count($_POST['items']));
?>
<p>
<!-- ruleid: berite.php.reflected-xss -->
<?= $_GET['msg'] ?>
<!-- ok: berite.php.reflected-xss -->
<?= htmlspecialchars($_GET['msg']) ?>
</p>
<?php

class EchoController extends Controller
{
    public function show(Request $request)
    {
        // ruleid: berite.php.reflected-xss
        return response('<h1>' . $request->input('title') . '</h1>');
    }

    public function safe(Request $request)
    {
        // ok: berite.php.reflected-xss
        return response('<h1>' . e($request->input('title')) . '</h1>');
    }
}

class HelloController extends AbstractController
{
    public function hello(Request $request): Response
    {
        // ruleid: berite.php.reflected-xss
        return new Response('<p>Hi ' . $request->query->get('name') . '</p>');
    }
}

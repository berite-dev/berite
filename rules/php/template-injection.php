<?php
// Test cases for berite.php.template-injection (opengrep --test). AGPL-3.0, see LICENSE.

$twig = new \Twig\Environment(new \Twig\Loader\FilesystemLoader('templates'));
// ruleid: berite.php.template-injection
$tpl = $twig->createTemplate('Hello ' . $_GET['name']);
// ruleid: berite.php.template-injection
$smarty->display('string:' . $_POST['body']);

// ok: berite.php.template-injection
echo $twig->render('hello.html.twig', ['name' => $_GET['name']]);
// ok: berite.php.template-injection
$smarty->assign('body', $_POST['body']);
// ok: berite.php.template-injection
$smarty->display('page.tpl');
// ok: berite.php.template-injection
$tpl = $twig->createTemplate('Hello {{ name }}');

class PreviewController extends Controller
{
    public function preview(Request $request)
    {
        // ruleid: berite.php.template-injection
        return Blade::render($request->input('template'), ['user' => $request->user()]);
    }

    public function show(Request $request)
    {
        // ok: berite.php.template-injection
        return Blade::render('Hello {{ $name }}', ['name' => $request->input('name')]);
    }
}

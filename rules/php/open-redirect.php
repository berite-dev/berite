<?php
// Test cases for berite.php.open-redirect (opengrep --test). AGPL-3.0, see LICENSE.

// ruleid: berite.php.open-redirect
header("Location: " . $_GET['redirect']);
$next = $_GET['next'];
// ruleid: berite.php.open-redirect
header("Location: $next");
// ruleid: berite.php.open-redirect
header('location:' . $_REQUEST['to'], true, 302);

// ok: berite.php.open-redirect
header('Location: /account?tab=' . urlencode($_GET['tab']));
// ok: berite.php.open-redirect
header("Location: /posts/{$_GET['id']}");
// ok: berite.php.open-redirect
header('Location: index.php?page=' . $_GET['page']);
// ok: berite.php.open-redirect
header('X-Request-Id: ' . $requestId);

class LoginController extends Controller
{
    public function after(Request $request)
    {
        // ruleid: berite.php.open-redirect
        return redirect($request->input('return_to'));
    }

    public function away(Request $request)
    {
        // ruleid: berite.php.open-redirect
        return redirect()->away($request->query('url'));
    }

    public function home(Request $request)
    {
        // ok: berite.php.open-redirect
        return redirect('/dashboard?ref=' . $request->query('ref'));
    }

    public function store(Request $request)
    {
        $page = $this->pages->create(['name' => $request->input('name')]);
        // ok: berite.php.open-redirect
        return redirect($page->getUrl());
    }

    public function back(Request $request)
    {
        // ruleid: berite.php.open-redirect
        return redirect($request->url() . $request->input('next'));
    }
}

class SecurityController extends AbstractController
{
    public function back(Request $request)
    {
        // ruleid: berite.php.open-redirect
        return new RedirectResponse($request->query->get('target'));
    }

    public function out(Request $request)
    {
        // ruleid: berite.php.open-redirect
        return $this->redirect($request->query->get('next'));
    }

    public function backToReferer(Request $request)
    {
        // ok: berite.php.open-redirect
        return $this->redirect($request->headers->get('referer'));
    }

    public function list(Request $request)
    {
        // ok: berite.php.open-redirect
        return $this->redirect('https://shop.example.com/list?page=' . $request->query->getInt('page'));
    }
}

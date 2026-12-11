<?php
// Test cases for berite.php.path-traversal (opengrep --test). AGPL-3.0, see LICENSE.

$name = $_GET['file'];
// ruleid: berite.php.path-traversal
readfile('/var/www/uploads/' . $name);
// ruleid: berite.php.path-traversal
$data = file_get_contents($_POST['path']);
// ruleid: berite.php.path-traversal
move_uploaded_file($_FILES['avatar']['tmp_name'], 'uploads/' . $_FILES['avatar']['name']);
// ruleid: berite.php.path-traversal
unlink("cache/{$_REQUEST['key']}");
// ruleid: berite.php.path-traversal
$fh = fopen($name, 'r');

// ok: berite.php.path-traversal
readfile('/var/www/uploads/' . basename($name));
// ok: berite.php.path-traversal
move_uploaded_file($_FILES['avatar']['tmp_name'], 'uploads/' . bin2hex(random_bytes(16)) . '.png');
// ok: berite.php.path-traversal
$data = file_get_contents($_FILES['avatar']['tmp_name']);
// ok: berite.php.path-traversal
$body = json_decode(file_get_contents('php://input'), true);
// ok: berite.php.path-traversal
$page = file_get_contents('https://api.example.com/items/' . $_GET['id']);
// ok: berite.php.path-traversal
$page = file_get_contents("http://{$_GET['host']}/status");
// ok: berite.php.path-traversal
$cfg = parse_ini_file(__DIR__ . '/app.ini');

$real = realpath('/var/www/uploads/' . $name);
if (str_starts_with($real, '/var/www/uploads/')) {
    // ok: berite.php.path-traversal
    readfile($real);
}

class DownloadController extends Controller
{
    public function show(Request $request)
    {
        // ruleid: berite.php.path-traversal
        return Storage::download('reports/' . $request->input('name'));
    }

    public function file(Request $request)
    {
        // ruleid: berite.php.path-traversal
        return response()->download(storage_path('app/' . $request->query('f')));
    }

    public function upload(Request $request)
    {
        $file = $request->file('doc');
        // ok: berite.php.path-traversal
        $file->move(public_path('docs'), $file->getClientOriginalName());
        // ruleid: berite.php.path-traversal
        $file->storeAs('docs', $file->getClientOriginalName());
        // ruleid: berite.php.path-traversal
        File::delete(public_path('docs/' . $request->input('old')));
        // ok: berite.php.path-traversal
        return Storage::url($file->store('docs'));
    }
}

class ExportController extends AbstractController
{
    public function export(Request $request)
    {
        // ruleid: berite.php.path-traversal
        return new BinaryFileResponse($this->dir . '/' . $request->query->get('name'));
    }
}

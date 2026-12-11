use namespace HH\Lib\File;

async function download(RequestParameters $params): Awaitable<string> {
  $name = $params->getString('name');
  // ruleid: berite.hack.path-traversal
  $f = File\open_read_only('/srv/files/'.$name);
  // ruleid: berite.hack.path-traversal
  $body = file_get_contents('/srv/files/'.$name);
  // ok: berite.hack.path-traversal
  $safe = file_get_contents('/srv/files/'.basename($name));
  // ok: berite.hack.path-traversal
  $fixed = file_get_contents('/srv/files/index.txt');
  return $body;
}

function remove_upload(): void {
  // ruleid: berite.hack.path-traversal
  unlink('/tmp/uploads/'.$_POST['file']);
  // ruleid: berite.hack.path-traversal
  readfile($_GET['page']);
}

function from_config(string $path): void {
  // ok: berite.hack.path-traversal
  readfile($path);
}

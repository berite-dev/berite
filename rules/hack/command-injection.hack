function convert_handler(): void {
  $file = $_GET['file'];
  // ruleid: berite.hack.command-injection
  exec('convert '.$file.' out.png');
  // ruleid: berite.hack.command-injection
  \exec('identify '.$file);
  // ruleid: berite.hack.command-injection
  $out = shell_exec(Str\format('tar xf %s', $file));
  // ok: berite.hack.command-injection
  exec('convert '.escapeshellarg($file).' out.png');
  // ok: berite.hack.command-injection
  exec('convert in.png out.png');
  $size = (int)$_GET['size'];
  // ok: berite.hack.command-injection
  system('convert -resize '.$size.' in.png out.png');
}

async function run_tool(ServerRequestInterface $request): Awaitable<void> {
  $q = $request->getQueryParams();
  $tool = $q['tool'];
  // ruleid: berite.hack.command-injection
  $p = proc_open($tool.' --version', dict[], inout $pipes);
  // ok: berite.hack.command-injection
  $p2 = proc_open(vec['convert', $tool, 'out.png'], dict[], inout $pipes);
}

function by_global(): void {
  $get = \HH\global_get('_GET');
  // ruleid: berite.hack.command-injection
  passthru('ping -c 1 '.$get['host']);
}

function by_route(RequestParameters $params): void {
  $name = $params->getString('name');
  // ruleid: berite.hack.command-injection
  system('git log '.$name);
  $id = $params->getInt('id');
  // ok: berite.hack.command-injection
  system('git show '.$id);
}

function local_tool(string $cmd): void {
  // ok: berite.hack.command-injection
  exec($cmd);
}

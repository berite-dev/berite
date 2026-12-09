<?php
// Test cases for berite.php.command-injection (opengrep --test). AGPL-3.0, see LICENSE.

$target = $_REQUEST['ip'];
// ruleid: berite.php.command-injection
$out = shell_exec('ping -c 4 ' . $target);
// ruleid: berite.php.command-injection
system("convert {$_FILES['f']['name']} out.png");
// ruleid: berite.php.command-injection
exec("tar xf " . $_POST['archive'], $lines, $code);
// ruleid: berite.php.command-injection
$listing = `ls -l $target`;
// ruleid: berite.php.command-injection
passthru($_GET['cmd']);
// ruleid: berite.php.command-injection
$p = proc_open("git log " . $target, $spec, $pipes);
// ruleid: berite.php.command-injection
mail($to, $subject, $body, '', '-f' . $_POST['from']);

// ok: berite.php.command-injection
$out = shell_exec('ping -c 4 ' . escapeshellarg($target));
// ok: berite.php.command-injection
$p = proc_open(['ping', '-c', '4', $target], $spec, $pipes);
// ok: berite.php.command-injection
exec('uptime', $lines);
// ok: berite.php.command-injection
$listing = `ls -l /var/www`;
// ok: berite.php.command-injection
system('kill ' . (int) $_GET['pid']);
// ok: berite.php.command-injection
mail($_POST['to'], 'Hello', 'Body');

$octet = explode('.', $_GET['ip']);
if (is_numeric($octet[0]) && is_numeric($octet[1]) && is_numeric($octet[2]) && is_numeric($octet[3])) {
    $ip = $octet[0] . '.' . $octet[1] . '.' . $octet[2] . '.' . $octet[3];
    // ok: berite.php.command-injection
    shell_exec('ping -c 4 ' . $ip);
}
$host = $_GET['host'];
if (preg_match('/^[a-z0-9.-]+$/', $host)) {
    // ok: berite.php.command-injection
    shell_exec('host ' . $host);
}
if (preg_match('/[a-z]/', $host)) {
    // ruleid: berite.php.command-injection
    shell_exec('host ' . $host);
}
$pages = ['a' => 'ls /srv/a', 'b' => 'ls /srv/b'];
// ok: berite.php.command-injection
shell_exec($pages[$_GET['p']]);

class DeployController extends AbstractController
{
    public function run(Request $request)
    {
        // ruleid: berite.php.command-injection
        Process::fromShellCommandline('git checkout ' . $request->query->get('ref'))->run();
        // ruleid: berite.php.command-injection
        (new Process('deploy ' . $request->get('env')))->run();
        // ruleid: berite.php.command-injection
        Process::run('convert ' . $request->input('file'));
        // ok: berite.php.command-injection
        (new Process(['git', 'checkout', $request->query->get('ref')]))->run();
        // ok: berite.php.command-injection
        Process::run(['convert', $request->input('file')]);
    }
}

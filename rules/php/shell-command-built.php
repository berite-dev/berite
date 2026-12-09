<?php
// Test cases for berite.php.shell-command-built (opengrep --test). AGPL-3.0, see LICENSE.

function backup($dir, $host, array $opts)
{
    // ruleid: berite.php.shell-command-built
    exec('tar czf /tmp/backup.tgz ' . $dir);
    // ruleid: berite.php.shell-command-built
    $out = shell_exec("ping -c 1 $host");
    // ruleid: berite.php.shell-command-built
    system("rsync -a {$opts['src']} /backup/");
    // ruleid: berite.php.shell-command-built
    $files = `ls $dir`;

    // ok: berite.php.shell-command-built
    exec('tar czf /tmp/backup.tgz ' . escapeshellarg($dir));
    // ok: berite.php.shell-command-built
    $out = shell_exec('ping -c 1 ' . escapeshellarg($host));
    // ok: berite.php.shell-command-built
    system('kill -HUP ' . (int) $opts['pid']);
    // ok: berite.php.shell-command-built
    exec('uptime');
    // ok: berite.php.shell-command-built
    $files = `ls /var/backups`;
    // ok: berite.php.shell-command-built
    exec($command);
}

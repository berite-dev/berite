<?php
// Test cases for berite.php.error-details-exposed (opengrep --test). AGPL-3.0, see LICENSE.

// ruleid: berite.php.error-details-exposed
ini_set('display_errors', '1');
// ruleid: berite.php.error-details-exposed
ini_set('display_errors', 1);
// ruleid: berite.php.error-details-exposed
phpinfo();

try {
    run();
} catch (Exception $e) {
    // ruleid: berite.php.error-details-exposed
    echo '<pre>' . $e->getTraceAsString() . '</pre>';
    // ok: berite.php.error-details-exposed
    error_log($e->getTraceAsString());
}

// ok: berite.php.error-details-exposed
ini_set('display_errors', '0');
// ok: berite.php.error-details-exposed
ini_set('log_errors', '1');

return [
    'name' => 'App',
    // ruleid: berite.php.error-details-exposed
    'debug' => true,
    // ok: berite.php.error-details-exposed
    'cache' => true,
];

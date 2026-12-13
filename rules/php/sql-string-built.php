<?php
// Test cases for berite.php.sql-string-built (opengrep --test). AGPL-3.0, see LICENSE.

function find($conn, $id, $table)
{
    // ruleid: berite.php.sql-string-built
    mysqli_query($conn, "SELECT * FROM users WHERE id = '$id'");
    // ruleid: berite.php.sql-string-built
    $this->db->query('SELECT * FROM users WHERE ' . $filter . ' AND active = 1');
    // ruleid: berite.php.sql-string-built
    $wpdb->get_results("SELECT * FROM {$wpdb->prefix}posts WHERE post_author = $id");
    // ok: berite.php.sql-string-built
    DB::statement("UPDATE users SET name = '{$user->name}' WHERE id = 1");

    // ok: berite.php.sql-string-built
    mysqli_query($conn, 'SELECT * FROM users WHERE id = ' . (int) $id);
    // ok: berite.php.sql-string-built
    mysqli_query($conn, "SELECT * FROM users WHERE name = '" . mysqli_real_escape_string($conn, $id) . "'");
    // ok: berite.php.sql-string-built
    $pdo->query('SELECT * FROM users WHERE name = ' . $pdo->quote($id));
    // ok: berite.php.sql-string-built
    $pdo->query('SELECT COUNT(*) FROM users');
    // ok: berite.php.sql-string-built
    $pdo->query($sql);
    // ok: berite.php.sql-string-built
    $this->db->query('SELECT COUNT(*) FROM ' . $table);
    // ok: berite.php.sql-string-built
    $wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->prefix}posts WHERE post_author = %d", $id));
    // ok: berite.php.sql-string-built
    $request->query('page' . $n);
    // ok: berite.php.sql-string-built
    User::query()->orderByRaw('FIELD(id, ' . implode(',', array_map('intval', $ids)) . ')');
}

// request data is sql-injection's finding; a value from elsewhere in the same function is still this rule's
function search_owner($conn)
{
    $name = $_GET['name'];
    $owner = load_owner();
    // ok: berite.php.sql-string-built
    mysqli_query($conn, "SELECT * FROM users WHERE name = '$name'");
    // ruleid: berite.php.sql-string-built
    mysqli_query($conn, "SELECT * FROM users WHERE owner = '$owner'");
}

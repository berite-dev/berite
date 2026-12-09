<?php
// Test cases for berite.php.ldap-injection (opengrep --test). AGPL-3.0, see LICENSE.

$user = $_POST['user'];
// ruleid: berite.php.ldap-injection
$res = ldap_search($conn, 'ou=people,dc=example,dc=com', "(uid=$user)");
// ruleid: berite.php.ldap-injection
$res = ldap_list($conn, 'ou=' . $_GET['ou'] . ',dc=example,dc=com', '(objectClass=person)');

// ok: berite.php.ldap-injection
$res = ldap_search($conn, 'ou=people,dc=example,dc=com', '(uid=' . ldap_escape($user, '', LDAP_ESCAPE_FILTER) . ')');
// ok: berite.php.ldap-injection
$res = ldap_search($conn, 'ou=people,dc=example,dc=com', '(objectClass=person)');

class DirectoryController extends AbstractController
{
    public function find(Request $request)
    {
        // ruleid: berite.php.ldap-injection
        return $this->ldap->query('dc=example,dc=com', '(mail=' . $request->query->get('mail') . ')')->execute();
    }

    public function findSafe(Request $request)
    {
        $mail = $this->ldap->escape($request->query->get('mail'), '', LdapInterface::ESCAPE_FILTER);
        // ok: berite.php.ldap-injection
        return $this->ldap->query('dc=example,dc=com', '(mail=' . $mail . ')')->execute();
    }
}

<?php
// Test cases for berite.php.sql-injection (opengrep --test). AGPL-3.0, see LICENSE.

function lookup($conn, PDO $pdo)
{
    $id = $_GET['id'];
    // ruleid: berite.php.sql-injection
    mysqli_query($conn, "SELECT * FROM users WHERE id = '$id'");
    // ruleid: berite.php.sql-injection
    $pdo->query("SELECT * FROM users WHERE name = '" . $_POST['name'] . "'");
    $sql = "DELETE FROM posts WHERE id = " . $_REQUEST['id'];
    // ruleid: berite.php.sql-injection
    $pdo->exec($sql);
    // ruleid: berite.php.sql-injection
    pg_query($conn, "SELECT * FROM t WHERE x = {$_COOKIE['x']}");

    // ok: berite.php.sql-injection
    $pdo->prepare("SELECT * FROM users WHERE id = ?")->execute([$id]);
    // ok: berite.php.sql-injection
    mysqli_query($conn, "SELECT * FROM users WHERE id = " . (int) $id);
    // ok: berite.php.sql-injection
    mysqli_query($conn, "SELECT * FROM users WHERE id = " . intval($_GET['id']));
    // ok: berite.php.sql-injection
    mysqli_query($conn, "SELECT * FROM users WHERE name = '" . mysqli_real_escape_string($conn, $id) . "'");
    // ok: berite.php.sql-injection
    $pdo->query("SELECT * FROM users WHERE name = " . $pdo->quote($id));
    // ok: berite.php.sql-injection
    mysqli_query($conn, "SELECT * FROM users WHERE id = '$constantId'");
}

class UserController extends Controller
{
    public function search(Request $request)
    {
        // ruleid: berite.php.sql-injection
        $rows = DB::select("SELECT * FROM users WHERE name = '" . $request->input('name') . "'");
        // ruleid: berite.php.sql-injection
        User::whereRaw("email = '" . $request->email . "'")->get();
        // ruleid: berite.php.sql-injection
        User::whereRaw("name = '" . $request->input('name') . "'")->firstOrFail();
        // ruleid: berite.php.sql-injection
        User::query()->orderByRaw($request->query('sort'))->get();
        // ruleid: berite.php.sql-injection
        DB::table('users')->select(DB::raw('count(*) as n, ' . request('col')))->get();

        // ok: berite.php.sql-injection
        User::where('name', $request->input('name'))->get();
        // ok: berite.php.sql-injection
        User::whereRaw('email = ?', [$request->email])->get();
        // ok: berite.php.sql-injection
        DB::table('users')->where('id', $request->id)->update($request->only(['name']));
        // ok: berite.php.sql-injection
        User::query()->orderBy('created_at')->limit($request->integer('n'))->get();
    }

    public function show(string $slug)
    {
        // ruleid: berite.php.sql-injection
        return DB::select("SELECT * FROM pages WHERE slug = '$slug'");
    }

    public function edit(string $slug)
    {
        $page = $this->pages->findBySlugOrFail($slug);
        // ok: berite.php.sql-injection
        return DB::select("SELECT * FROM revisions WHERE page = '{$page->name}'");
    }
}

class PostRepository
{
    public function find(Symfony\Component\HttpFoundation\Request $request, EntityManagerInterface $em)
    {
        $title = $request->query->get('title');
        // ruleid: berite.php.sql-injection
        $q = $em->createQuery("SELECT p FROM App\Entity\Post p WHERE p.title = '" . $title . "'");
        // ruleid: berite.php.sql-injection
        $em->createQueryBuilder()->select('p')->from(Post::class, 'p')->where('p.title = ' . $title);
        // ruleid: berite.php.sql-injection
        $this->connection->fetchAllAssociative('SELECT * FROM post WHERE slug = ' . $request->get('slug'));

        // ok: berite.php.sql-injection
        $em->createQuery('SELECT p FROM App\Entity\Post p WHERE p.title = :t')->setParameter('t', $title);
        // ok: berite.php.sql-injection
        $em->createQuery('SELECT p FROM App\Entity\Post p WHERE p.id = ' . $request->query->getInt('id'));
        // ok: berite.php.sql-injection
        $xpath->query("//user[@name='$title']");
    }

    // a method of a class that is no controller: its parameters are the caller's data
    public function byName(string $name)
    {
        // ok: berite.php.sql-injection
        return $this->connection->fetchAllAssociative("SELECT * FROM post WHERE name = '$name'");
    }
}

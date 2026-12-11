<?php
// Test cases for berite.php.mass-assignment (opengrep --test). AGPL-3.0, see LICENSE.

class UserController extends Controller
{
    public function store(Request $request)
    {
        // ruleid: berite.php.mass-assignment
        $user = User::create($request->all());
        // ruleid: berite.php.mass-assignment
        $user->update($request->input());
        // ruleid: berite.php.mass-assignment
        $user->forceFill(request()->all())->save();

        // ok: berite.php.mass-assignment
        $user = User::create($request->validated());
        // ok: berite.php.mass-assignment
        $user->update($request->only(['name', 'email']));
        // ok: berite.php.mass-assignment
        $user->update(['name' => $request->input('name')]);
        // ok: berite.php.mass-assignment
        Log::info('signup', $request->all());
        return $user;
    }
}

// ruleid: berite.php.mass-assignment
extract($_POST);
// ruleid: berite.php.mass-assignment
parse_str($_SERVER['QUERY_STRING']);
// ruleid: berite.php.mass-assignment
$db->insert('users', $_POST) && Post::create($_POST);

// ok: berite.php.mass-assignment
extract($_POST, EXTR_PREFIX_ALL, 'in');
// ok: berite.php.mass-assignment
parse_str($_SERVER['QUERY_STRING'], $query);
// ok: berite.php.mass-assignment
extract($row);

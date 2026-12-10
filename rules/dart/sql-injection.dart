import 'package:postgres/postgres.dart';
import 'package:shelf/shelf.dart';
import 'package:shelf_router/shelf_router.dart';

late Connection conn;

Future<Response> search(Request request) async {
  final term = request.url.queryParameters['q'] ?? '';
  // ruleid: berite.dart.sql-injection
  final rows = await conn.execute("SELECT id FROM items WHERE title LIKE '%$term%'");
  // ok: berite.dart.sql-injection
  await conn.execute(Sql.named('SELECT id FROM items WHERE title LIKE @t'), parameters: {'t': '%$term%'});
  return Response.ok('${rows.length}');
}

Router api() {
  final router = Router();
  router.delete('/posts/<id>', (Request request, String id) async {
    // ruleid: berite.dart.sql-injection
    await conn.execute('DELETE FROM posts WHERE id = ' + id);
    final n = int.parse(id);
    // ok: berite.dart.sql-injection
    await conn.execute('DELETE FROM posts WHERE id = $n');
    return Response(204);
  });
  router.post('/notes', (Request request) async {
    final body = await request.readAsString();
    // ruleid: berite.dart.sql-injection
    await db.rawInsert("INSERT INTO notes(text) VALUES ('$body')");
    // ok: berite.dart.sql-injection
    await db.rawInsert('INSERT INTO notes(text) VALUES (?)', [body]);
    return Response(201);
  });
  return router;
}

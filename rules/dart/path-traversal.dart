import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:shelf/shelf.dart';

const base = '/srv/uploads';

Future<Response> download(Request request, String name) async {
  // ruleid: berite.dart.path-traversal
  final f = File(p.join(base, name));
  return Response.ok(await f.readAsBytes());
}

Future<Response> remove(Request request) async {
  final name = request.url.queryParameters['f'] ?? '';
  // ruleid: berite.dart.path-traversal
  await File('$base/$name').delete();
  // ok: berite.dart.path-traversal
  await File(p.join(base, p.basename(name))).delete();
  // ok: berite.dart.path-traversal
  await File(p.join(base, 'index.html')).readAsString();
  return Response(204);
}

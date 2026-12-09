import 'dart:io';

import 'package:shelf/shelf.dart';

Response login(Request request) {
  final next = request.url.queryParameters['next'] ?? '/';
  // ruleid: berite.dart.open-redirect
  return Response.found(next);
}

Response home(Request request) {
  // ok: berite.dart.open-redirect
  return Response.found('/dashboard');
}

Future<void> serve(HttpRequest request) async {
  final to = request.uri.queryParameters['to'] ?? '/';
  // ruleid: berite.dart.open-redirect
  await request.response.redirect(Uri.parse(to));
  // ok: berite.dart.open-redirect
  await request.response.redirect(Uri.parse('/'));
}

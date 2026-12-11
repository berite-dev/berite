import 'dart:io';

import 'package:dart_frog/dart_frog.dart';

Future<Response> onRequest(RequestContext context) async {
  final params = context.request.uri.queryParameters;
  final file = params['file'] ?? '';
  // ruleid: berite.dart.command-injection
  await Process.run('sh', ['-c', 'convert $file out.png']);
  final tool = params['tool'] ?? 'ls';
  // ruleid: berite.dart.command-injection
  await Process.start(tool, []);
  // ruleid: berite.dart.command-injection
  Process.runSync('convert', [file, 'out.png'], runInShell: true);
  // ok: berite.dart.command-injection
  await Process.run('convert', [file, 'out.png']);
  // ok: berite.dart.command-injection
  await Process.run('git', ['status']);
  return Response(body: 'ok');
}

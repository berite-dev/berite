import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:shelf/shelf.dart';

final cache = <String, String>{};

Future<Response> preview(Request request) async {
  final url = request.url.queryParameters['url'] ?? '';
  // ruleid: berite.dart.ssrf
  final res = await http.get(Uri.parse(url));
  final client = HttpClient();
  // ruleid: berite.dart.ssrf
  final req = await client.getUrl(Uri.parse(url));
  await req.close();
  // ok: berite.dart.ssrf
  await http.get(Uri.parse('https://api.example.com/status'));
  // ok: berite.dart.ssrf
  final hit = cache[url];
  return Response.ok('${res.statusCode} $hit');
}

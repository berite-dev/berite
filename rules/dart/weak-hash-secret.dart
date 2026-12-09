import 'dart:convert';

import 'package:crypto/crypto.dart';

String store(String password, String imageUrl) {
  // ruleid: berite.dart.weak-hash-secret
  final hash = md5.convert(utf8.encode(password)).toString();
  // ruleid: berite.dart.weak-hash-secret
  final legacy = sha1.convert(utf8.encode('$password:salt')).toString();
  // ok: berite.dart.weak-hash-secret
  final cacheKey = md5.convert(utf8.encode(imageUrl)).toString();
  // ok: berite.dart.weak-hash-secret
  final good = sha256.convert(utf8.encode(password)).toString();
  return '$hash $legacy $cacheKey $good';
}

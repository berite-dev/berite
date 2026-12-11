import 'dart:io';

HttpClient insecure() {
  final client = HttpClient();
  // ruleid: berite.dart.tls-verify-disabled
  client.badCertificateCallback = (cert, host, port) => true;
  return client;
}

HttpClient insecureCascade() {
  // ruleid: berite.dart.tls-verify-disabled
  return HttpClient()..badCertificateCallback = (X509Certificate cert, String host, int port) => true;
}

Future<SecureSocket> connect() {
  // ruleid: berite.dart.tls-verify-disabled
  return SecureSocket.connect('db.internal', 5432, onBadCertificate: (_) {
    return true;
  });
}

HttpClient pinned(String pin) {
  final client = HttpClient();
  // ok: berite.dart.tls-verify-disabled
  client.badCertificateCallback = (cert, host, port) => host == 'localhost' && cert.sha1.toString() == pin;
  return client;
}

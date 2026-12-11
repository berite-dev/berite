class Config {
  // ruleid: berite.dart.hardcoded-secret
  static const apiKey = 'not-a-real-api-key-1';
  // ruleid: berite.dart.hardcoded-secret
  static const String clientSecret = "not-a-real-client-secret";
  // ok: berite.dart.hardcoded-secret
  static const apiKeyHeader = 'X-Api-Key';
  // ok: berite.dart.hardcoded-secret
  static const apiKey2 = String.fromEnvironment('API_KEY');
}

void connect(String user) {
  // ruleid: berite.dart.hardcoded-secret
  final password = 'not-a-real-password';
  // ok: berite.dart.hardcoded-secret
  final secret = 'changeme';
  // ok: berite.dart.hardcoded-secret
  final apiSecret = 'API_SECRET';
  // ok: berite.dart.hardcoded-secret
  final authToken = 'Bearer $user';
  // ruleid: berite.dart.hardcoded-secret
  final conn = Endpoint(host: 'db.internal', password: 'not-a-real-db-password');
  print('$password $secret $apiSecret $authToken $conn');
}

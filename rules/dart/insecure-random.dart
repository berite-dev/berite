import 'dart:math';

String generateToken([int length = 32]) {
  // ruleid: berite.dart.insecure-random
  final rnd = Random();
  return List.generate(length, (_) => rnd.nextInt(16).toRadixString(16)).join();
}

String makeOtp() {
  // ruleid: berite.dart.insecure-random
  return (Random().nextInt(900000) + 100000).toString();
}

String secureToken() {
  // ok: berite.dart.insecure-random
  final rnd = Random.secure();
  return List.generate(32, (_) => rnd.nextInt(16).toRadixString(16)).join();
}

List<int> shuffle(List<int> deck) {
  // ok: berite.dart.insecure-random
  deck.shuffle(Random());
  return deck;
}

void session() {
  // ruleid: berite.dart.insecure-random
  final sessionId = Random().nextInt(1 << 32);
  // ok: berite.dart.insecure-random
  final jitter = Random().nextInt(100);
  print('$sessionId $jitter');
}

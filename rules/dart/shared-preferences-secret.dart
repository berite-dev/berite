import 'package:shared_preferences/shared_preferences.dart';

class Keys {
  static const accessToken = 'access_token';
}

Future<void> signIn(String password, String token, String user) async {
  final prefs = await SharedPreferences.getInstance();
  // ruleid: berite.dart.shared-preferences-secret
  await prefs.setString('password', password);
  // ruleid: berite.dart.shared-preferences-secret
  await prefs.setString(Keys.accessToken, token);
  // ok: berite.dart.shared-preferences-secret
  await prefs.setString('username', user);
  // ok: berite.dart.shared-preferences-secret
  await prefs.setString('tokenExpiry', DateTime.now().toIso8601String());
  // ok: berite.dart.shared-preferences-secret
  await prefs.setBool('hasToken', true);
}

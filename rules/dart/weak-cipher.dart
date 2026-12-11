import 'package:encrypt/encrypt.dart';
import 'package:pointycastle/export.dart';

String seal(String text, Key key, IV iv) {
  // ruleid: berite.dart.weak-cipher
  final ecb = Encrypter(AES(key, mode: AESMode.ecb));
  // ruleid: berite.dart.weak-cipher
  final des = ECBBlockCipher(DESedeEngine());
  // ok: berite.dart.weak-cipher
  final gcm = Encrypter(AES(key, mode: AESMode.gcm));
  // ok: berite.dart.weak-cipher
  final pc = GCMBlockCipher(AESEngine());
  return '${ecb.encrypt(text).base64} $des ${gcm.encrypt(text, iv: iv).base64} $pc';
}

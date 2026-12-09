let register db name password =
  (* ruleid: berite.ocaml.weak-hash *)
  let h = Digest.to_hex (Digest.string password) in
  save db name h

let hash_password s =
  (* ruleid: berite.ocaml.weak-hash *)
  Digestif.SHA1.to_hex (Digestif.SHA1.digest_string s)

let check_password user pwd =
  (* ruleid: berite.ocaml.weak-hash *)
  user.hash = Digest.to_hex (Digest.string pwd)

let etag body =
  (* ok: berite.ocaml.weak-hash *)
  Digest.to_hex (Digest.string body)

let hash_password_ok s =
  (* ok: berite.ocaml.weak-hash *)
  Digestif.SHA256.to_hex (Digestif.SHA256.digest_string s)

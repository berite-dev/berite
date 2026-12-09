let new_session user =
  (* ruleid: berite.ocaml.insecure-random *)
  let session_id = Printf.sprintf "%08x%08x" (Random.bits ()) (Random.bits ()) in
  { user with session_id }

(* ruleid: berite.ocaml.insecure-random *)
let api_key = string_of_int (Random.int 1_000_000_000)

let make_token () =
  (* ruleid: berite.ocaml.insecure-random *)
  String.init 32 (fun _ -> Char.chr (97 + Random.int 26))

let new_session_ok user =
  (* ok: berite.ocaml.insecure-random *)
  let session_id = Mirage_crypto_rng.generate 16 in
  { user with session_id }

let backoff () =
  (* ok: berite.ocaml.insecure-random *)
  let delay = Random.float 0.5 in
  Unix.sleepf delay

(* a project module that wraps a cryptographic generator *)
(* ok: berite.ocaml.insecure-random *)
let fallback_secrets = lazy [Random.random 32]

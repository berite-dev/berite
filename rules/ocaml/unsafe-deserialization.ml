let import request =
  let%lwt body = Dream.body request in
  (* ruleid: berite.ocaml.unsafe-deserialization *)
  let (state : int list) = Marshal.from_string body 0 in
  Dream.html (string_of_int (List.length state))

let import_cohttp body =
  Cohttp_lwt.Body.to_string body >>= fun data ->
  (* ruleid: berite.ocaml.unsafe-deserialization *)
  let v = Marshal.from_bytes (Bytes.of_string data) 0 in
  Lwt.return v

let import_json request =
  let%lwt body = Dream.body request in
  (* ok: berite.ocaml.unsafe-deserialization *)
  let json = Yojson.Safe.from_string body in
  Dream.json (Yojson.Safe.to_string json)

let load_cache path =
  let ic = open_in_bin path in
  (* ok: berite.ocaml.unsafe-deserialization *)
  let v = Marshal.from_channel ic in
  close_in ic;
  v

let convert request =
  let file = Dream.param request "file" in
  (* ruleid: berite.ocaml.command-injection *)
  let _ = Sys.command ("convert " ^ file ^ " out.png") in
  Dream.html "ok"

let archive request =
  match Dream.query request "dir" with
  | None -> Dream.empty `Bad_Request
  | Some dir ->
    (* ruleid: berite.ocaml.command-injection *)
    let ic = Unix.open_process_in (Printf.sprintf "tar czf - %s" dir) in
    Dream.html (In_channel.input_all ic)

let run request =
  (* ruleid: berite.ocaml.command-injection *)
  ignore (Unix.system (Dream.header request "X-Tool" |> Option.get));
  Dream.html "ok"

let routes =
  Dream.router [
    Dream.post "/ping/:host" (fun request ->
      let host = Dream.param request "host" in
      (* ruleid: berite.ocaml.command-injection *)
      ignore (Sys.command (Filename.concat "/usr/bin" "ping -c 1 " ^ host));
      Dream.html "ok");
  ]

let convert_ok request =
  let file = Dream.param request "file" in
  (* ok: berite.ocaml.command-injection *)
  let _ = Sys.command (Filename.quote_command "convert" [file; "out.png"]) in
  (* ok: berite.ocaml.command-injection *)
  let _ = Sys.command "convert in.png out.png" in
  Dream.html "ok"

let local_tool settings =
  (* ok: berite.ocaml.command-injection *)
  Sys.command settings.command

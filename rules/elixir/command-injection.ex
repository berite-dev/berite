# Test cases for berite.elixir.command-injection (opengrep --test). AGPL-3.0, see LICENSE.
defmodule MediaWeb.ImageController do
  use MediaWeb, :controller

  def convert(conn, %{"tool" => tool, "file" => file}) do
    # ruleid: berite.elixir.command-injection
    System.cmd(tool, [file])
    # ok: berite.elixir.command-injection
    System.cmd("convert", [file, "out.png"])
    # ruleid: berite.elixir.command-injection
    System.cmd("sh", ["-c", "convert " <> file <> " out.png"])
    # ruleid: berite.elixir.command-injection
    System.cmd("/bin/bash", ["-lc", "ls #{file}"])
    # ok: berite.elixir.command-injection
    System.cmd("sh", ["-c", "convert in.png out.png"])
    send_resp(conn, 200, "ok")
  end

  def ping(conn, params) do
    # ruleid: berite.elixir.command-injection
    :os.cmd(String.to_charlist("ping -c 1 " <> params["host"]))
    # ruleid: berite.elixir.command-injection
    System.shell("dig " <> params["host"])
    [ua | _] = get_req_header(conn, "user-agent")
    # ruleid: berite.elixir.command-injection
    Port.open({:spawn, "logger " <> ua}, [:binary])
    # ok: berite.elixir.command-injection
    :os.cmd(~c"uptime")
    send_resp(conn, 200, "ok")
  end
end

defmodule Media.Jobs do
  def thumbnail(path) do
    # ok: berite.elixir.command-injection
    System.shell("convert " <> path <> " thumb.png")
  end
end

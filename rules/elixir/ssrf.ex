# Test cases for berite.elixir.ssrf (opengrep --test). AGPL-3.0, see LICENSE.
defmodule PreviewWeb.LinkController do
  use PreviewWeb, :controller

  def preview(conn, %{"url" => url}) do
    # ruleid: berite.elixir.ssrf
    {:ok, resp} = HTTPoison.get(url)
    # ruleid: berite.elixir.ssrf
    resp2 = Req.get!(url)
    # ok: berite.elixir.ssrf
    resp3 = Req.get!("https://api.example.org/preview", params: [url: url])
    json(conn, %{a: resp.status_code, b: resp2.status, c: resp3.status})
  end

  def fetch(conn, params) do
    # ruleid: berite.elixir.ssrf
    Finch.build(:get, params["target"]) |> Finch.request(Preview.Finch)
    # ruleid: berite.elixir.ssrf
    HTTPoison.request(:post, "http://" <> params["host"] <> "/hook", "")
    # ruleid: berite.elixir.ssrf
    :httpc.request(:get, {String.to_charlist(params["u"]), []}, [], [])
    # ok: berite.elixir.ssrf
    HTTPoison.get("https://status.example.org/health")
    send_resp(conn, 200, "")
  end
end

defmodule Preview.Worker do
  def run(url) do
    # ok: berite.elixir.ssrf
    HTTPoison.get(url)
  end
end

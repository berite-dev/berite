# Test cases for berite.elixir.open-redirect (opengrep --test). AGPL-3.0, see LICENSE.
defmodule PortalWeb.SessionController do
  use PortalWeb, :controller

  def create(conn, %{"return_to" => return_to}) do
    # ruleid: berite.elixir.open-redirect
    redirect(conn, external: return_to)
  end

  def back(conn, params) do
    # ok: berite.elixir.open-redirect
    redirect(conn, to: params["path"])
  end

  def out(conn, params) do
    conn
    # ok: berite.elixir.open-redirect
    |> put_resp_header("location", params["next"])
    |> send_resp(201, "")
  end

  def short(conn, %{"code" => code}) do
    # ok: berite.elixir.open-redirect
    redirect(conn, external: Portal.ShortLinks.target_for!(code))
  end

  def ref(conn, _params) do
    [referer | _] = get_req_header(conn, "referer")
    # ruleid: berite.elixir.open-redirect
    Phoenix.Controller.redirect(conn, external: referer)
  end

  def docs(conn, _params) do
    # ok: berite.elixir.open-redirect
    redirect(conn, external: "https://docs.example.org")
  end

  def canonical(conn, _params) do
    # ok: berite.elixir.open-redirect
    redirect(conn, external: PortalWeb.Endpoint.url() <> "/?" <> conn.query_string)
  end

  def oauth(conn, params) do
    {:ok, uri} = validate_redirect_uri(params["client_id"], params["redirect_uri"])
    # ok: berite.elixir.open-redirect
    redirect(conn, external: uri)
  end
end

defmodule PortalWeb.LinkLive do
  use PortalWeb, :live_view

  def handle_event("go", %{"url" => url}, socket) do
    # ruleid: berite.elixir.open-redirect
    {:noreply, redirect(socket, external: url)}
  end
end

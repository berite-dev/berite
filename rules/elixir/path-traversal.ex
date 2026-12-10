# Test cases for berite.elixir.path-traversal (opengrep --test). AGPL-3.0, see LICENSE.
defmodule DocsWeb.FileController do
  use DocsWeb, :controller

  @root "/srv/docs"

  def show(conn, %{"name" => name}) do
    # ruleid: berite.elixir.path-traversal
    body = File.read!(Path.join(@root, name))
    # ok: berite.elixir.path-traversal
    body2 = File.read!(Path.join(@root, Path.basename(name)))
    text(conn, body <> body2)
  end

  def download(conn, params) do
    path = @root <> "/" <> params["file"]
    # ruleid: berite.elixir.path-traversal
    send_download(conn, {:file, path})
  end

  def raw(conn, params) do
    # ruleid: berite.elixir.path-traversal
    send_file(conn, 200, Path.join(@root, params["f"]))
  end

  def delete(conn, %{"f" => f}) do
    # ruleid: berite.elixir.path-traversal
    File.rm!(Path.join(@root, f))
    case Path.safe_relative(f, @root) do
      # ok: berite.elixir.path-traversal
      {:ok, rel} -> File.rm!(Path.join(@root, rel))
      :error -> :ok
    end
    # ok: berite.elixir.path-traversal
    File.write!(Path.join(@root, "audit.log"), "deleted")
    send_resp(conn, 204, "")
  end
end

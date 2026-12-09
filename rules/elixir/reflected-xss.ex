# Test cases for berite.elixir.reflected-xss (opengrep --test). AGPL-3.0, see LICENSE.
defmodule SearchWeb.PageController do
  use SearchWeb, :controller

  def search(conn, %{"q" => q}) do
    # ruleid: berite.elixir.reflected-xss
    html(conn, "<h1>Results for " <> q <> "</h1>")
  end

  def greet(conn, params) do
    # ruleid: berite.elixir.reflected-xss
    render(conn, :greet, banner: raw("<b>" <> params["name"] <> "</b>"))
  end

  def note(conn, params) do
    # ruleid: berite.elixir.reflected-xss
    render(conn, :note, body: {:safe, params["body"]})
  end

  def safe(conn, %{"q" => q}) do
    # ok: berite.elixir.reflected-xss
    html(conn, "<h1>Results for " <> Phoenix.HTML.safe_to_string(Phoenix.HTML.html_escape(q)) <> "</h1>")
  end

  def plain(conn, %{"q" => q}) do
    # ok: berite.elixir.reflected-xss
    render(conn, :plain, q: q)
  end

  def page(conn, %{"slug" => slug}) do
    # ok: berite.elixir.reflected-xss
    render(conn, :page, body: raw(Search.Pages.rendered_body!(slug)))
  end
end

defmodule SearchWeb.Helpers do
  def bold(text) do
    # ok: berite.elixir.reflected-xss
    Phoenix.HTML.raw("<b>" <> text <> "</b>")
  end
end

# Test cases for berite.elixir.code-injection (opengrep --test). AGPL-3.0, see LICENSE.
defmodule CalcWeb.CalcController do
  use CalcWeb, :controller

  def eval(conn, %{"expr" => expr}) do
    # ruleid: berite.elixir.code-injection
    {result, _} = Code.eval_string(expr)
    # ok: berite.elixir.code-injection
    {n, _} = Integer.parse(expr)
    json(conn, %{result: result, n: n})
  end

  def greet(conn, params) do
    # ruleid: berite.elixir.code-injection
    html = EEx.eval_string("Hello " <> params["name"], [])
    # ok: berite.elixir.code-injection
    safe = EEx.eval_string("Hello <%= name %>", name: params["name"])
    # ruleid: berite.elixir.code-injection
    Code.eval_quoted(Code.string_to_quoted!(conn.query_params["q"]))
    html(conn, html <> safe)
  end
end

defmodule CalcWeb.ExprLive do
  use CalcWeb, :live_view

  def handle_event("run", %{"code" => code}, socket) do
    # ruleid: berite.elixir.code-injection
    Code.eval_string(code, [], __ENV__)
    {:noreply, socket}
  end
end

defmodule Calc.Config do
  def load(text) do
    # ok: berite.elixir.code-injection
    Code.eval_string(text)
  end
end

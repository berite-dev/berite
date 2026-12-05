# Test cases for berite.ruby.reflected-xss (opengrep --test). AGPL-3.0, see LICENSE.
class GreetingsController < ApplicationController
  def show
    # ruleid: berite.ruby.reflected-xss
    @title = "<b>#{params[:name]}</b>".html_safe
    # ruleid: berite.ruby.reflected-xss
    flash[:notice] = "Saved #{params[:label]}".html_safe
    # ruleid: berite.ruby.reflected-xss
    render html: "<h1>Hi #{params[:name]}</h1>".html_safe
    # ok: berite.ruby.reflected-xss
    @safe = "<b>#{ERB::Util.html_escape(params[:name])}</b>".html_safe
    # ok: berite.ruby.reflected-xss
    @plain = "<b>static</b>".html_safe
  end

  helper_method def banner
    # ruleid: berite.ruby.reflected-xss
    raw(params[:banner])
  end
end

class Hello < Roda
  route do |r|
    r.get "hello" do
      name = typecast_params.str("name")
      # ruleid: berite.ruby.reflected-xss
      response.write("<h1>Hello #{name}</h1>")
    end
    r.get "hello2" do
      name = typecast_params.str("name")
      # ok: berite.ruby.reflected-xss
      response.write("<h1>Hello #{h(name)}</h1>")
    end
    r.get "count" do
      # ok: berite.ruby.reflected-xss
      response.write("<p>#{typecast_params.pos_int("n")}</p>")
    end
    r.get "ret" do
      # ruleid: berite.ruby.reflected-xss
      "<h1>Hello #{r.params["name"]}</h1>"
    end
    r.on "x" do
      r.get "ret2" do |id|
        n = r.params["n"]
        log(n)
        # ruleid: berite.ruby.reflected-xss
        "<b>#{n}</b>"
      end
    end
    r.get "notlast" do
      n = r.params["n"]
      # ok: berite.ruby.reflected-xss
      x = "<b>#{n}</b>"
      "<p>static</p>"
    end
    r.get "esc" do
      # ok: berite.ruby.reflected-xss
      "<h1>Hello #{h(r.params["name"])}</h1>"
    end
    r.get "json" do
      # ok: berite.ruby.reflected-xss
      "#{r.params["name"]}"
    end
    r.root do
      # ruleid: berite.ruby.reflected-xss
      "<p>#{r.params["q"]}</p>"
    end
  end
end

class Hi < Sinatra::Base
  get "/hi" do
    # ruleid: berite.ruby.reflected-xss
    "<b>#{params[:name]}</b>"
  end
  get "/hi2" do
    name = params[:name]
    # ok: berite.ruby.reflected-xss
    puts "<b>#{name}</b>"
    erb :hi
  end
end

def helper(params)
  items.each do |i|
    # ok: berite.ruby.reflected-xss
    "<li>#{i}</li>"
  end
end

# a block's or a lambda's own parameter named params is not the request's params
class LocalParams
  def run(items)
    # ok: berite.ruby.reflected-xss
    items.each { |params| "<b>#{params[:name]}</b>".html_safe }
    # ok: berite.ruby.reflected-xss
    handler = ->(params) { "<b>#{params[:name]}</b>".html_safe }
    # ruleid: berite.ruby.reflected-xss
    other = ->(item) { "<b>#{params[:name]}</b>".html_safe }
  end
end

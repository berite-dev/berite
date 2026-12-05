# Test cases for berite.ruby.code-injection (opengrep --test). AGPL-3.0, see LICENSE.
class CalcController < ApplicationController
  def show
    # ruleid: berite.ruby.code-injection
    result = eval(params[:expr])
    # ruleid: berite.ruby.code-injection
    Widget.class_eval("def label; '#{params[:label]}'; end")
    # ruleid: berite.ruby.code-injection
    page = ERB.new(params[:template]).result(binding)
    # ruleid: berite.ruby.code-injection
    render inline: "<p>#{params[:greeting]}</p>"
    # ok: berite.ruby.code-injection
    total = eval("1 + 2")
    # ok: berite.ruby.code-injection
    Widget.class_eval { attr_accessor :label }
    # ok: berite.ruby.code-injection
    render inline: "<p><%= greeting %></p>", locals: { greeting: params[:greeting] }
    [result, page, total]
  end
end

class Calc < Roda
  route do |r|
    r.post "run" do
      # ruleid: berite.ruby.code-injection
      binding.eval(r.params["code"])
    end
  end
end

# a block's or a lambda's own parameter named params is not the request's params
class LocalParams
  def run(items)
    # ok: berite.ruby.code-injection
    items.each { |params| eval(params[:expr]) }
    # ok: berite.ruby.code-injection
    handler = ->(params) { eval(params[:expr]) }
    # ruleid: berite.ruby.code-injection
    other = ->(item) { eval(params[:expr]) }
  end
end

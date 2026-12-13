# Test cases for berite.ruby.eval-dynamic (opengrep --test). AGPL-3.0, see LICENSE.
class Calculator
  def compute(expr, record, field)
    # ruleid: berite.ruby.eval-dynamic
    eval(expr)
    # ruleid: berite.ruby.eval-dynamic
    record.instance_eval("self.#{field}")
    # ruleid: berite.ruby.eval-dynamic
    binding.eval(expr)
    # ok: berite.ruby.eval-dynamic
    eval("1 + 2")
    # ok: berite.ruby.eval-dynamic
    record.instance_eval { field }
    # ok: berite.ruby.eval-dynamic
    record.public_send(field)
  end

  %w[name email].each do |attr|
    # ok: berite.ruby.eval-dynamic
    class_eval <<~RUBY, __FILE__, __LINE__ + 1
      def #{attr}_present? = !#{attr}.nil?
    RUBY
  end
end

# request data is code-injection's finding; a value from elsewhere in the same action is still this rule's
class FormulasController < ApplicationController
  def show
    stored = Setting.formula
    # ok: berite.ruby.eval-dynamic
    eval(params[:expr])
    # ruleid: berite.ruby.eval-dynamic
    eval(stored)
  end
end

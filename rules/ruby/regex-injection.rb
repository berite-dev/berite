# Test cases for berite.ruby.regex-injection (opengrep --test). AGPL-3.0, see LICENSE.
class SearchController < ApplicationController
  def index
    # ruleid: berite.ruby.regex-injection
    matcher = Regexp.new(params[:pattern])
    q = params[:q]
    # ruleid: berite.ruby.regex-injection
    hits = Product.all.select { |p| p.name =~ /#{q}/i }
    # ok: berite.ruby.regex-injection
    exact = Regexp.new(Regexp.escape(params[:q]))
    # ok: berite.ruby.regex-injection
    fixed = Regexp.new("\\A[a-z]+\\z")
    render json: [matcher, hits, exact, fixed]
  end
end

# a block's or a lambda's own parameter named params is not the request's params
class LocalParams
  def run(items)
    # ok: berite.ruby.regex-injection
    items.each { |params| Regexp.new(params[:pattern]) }
    # ok: berite.ruby.regex-injection
    handler = ->(params) { Regexp.new(params[:pattern]) }
    # ruleid: berite.ruby.regex-injection
    other = ->(item) { Regexp.new(params[:pattern]) }
  end
end

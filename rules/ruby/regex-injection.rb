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

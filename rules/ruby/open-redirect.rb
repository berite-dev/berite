# Test cases for berite.ruby.open-redirect (opengrep --test). AGPL-3.0, see LICENSE.
class SessionsController < ApplicationController
  def create
    user = User.authenticate(params[:email], params[:password])
    # ruleid: berite.ruby.open-redirect
    redirect_to params[:return_to] if user
    # ruleid: berite.ruby.open-redirect
    redirect_to(request.referer)
    # ruleid: berite.ruby.open-redirect
    redirect_to "/#{params[:next]}"
    # ok: berite.ruby.open-redirect
    redirect_to "/account/#{params[:tab]}"
    # ok: berite.ruby.open-redirect
    redirect_to url_from(params[:return_to]) || root_path
    # ok: berite.ruby.open-redirect
    redirect_to params[:return_to], allow_other_host: false
    # ok: berite.ruby.open-redirect
    redirect_to dashboard_path
  end
end

class Web < Roda
  route do |r|
    r.get "out" do
      # ruleid: berite.ruby.open-redirect
      r.redirect typecast_params.str("to")
    end
    r.on "teams", String do |name|
      team = Team.first(name:)
      # ok: berite.ruby.open-redirect
      r.redirect team
      member = team.members.find { |m| m.handle == name }
      # ok: berite.ruby.open-redirect
      r.redirect member
    end
    r.get "docs", String do |page|
      # ok: berite.ruby.open-redirect
      r.redirect "#{sso_authorize_url}?#{URI.encode_www_form(state: page)}"
      # ruleid: berite.ruby.open-redirect
      r.redirect "#{r.params["base"]}?x=1"
      # ok: berite.ruby.open-redirect
      r.redirect(r.path)
      # ok: berite.ruby.open-redirect
      r.redirect "https://docs.example.com/#{page}"
    end
  end
end

# a block's or a lambda's own parameter named params is not the request's params
class LocalParams
  def run(items)
    # ok: berite.ruby.open-redirect
    items.each { |params| redirect_to params[:return_to] }
    # ok: berite.ruby.open-redirect
    handler = ->(params) { redirect_to params[:return_to] }
    # ruleid: berite.ruby.open-redirect
    other = ->(item) { redirect_to params[:return_to] }
  end
end

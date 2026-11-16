# Test cases for berite.ruby.cookie-insecure (opengrep --test). AGPL-3.0, see LICENSE.
# ruleid: berite.ruby.cookie-insecure
Shop::Application.config.session_store :cookie_store, key: "_shop_session", httponly: false

class PrefsController < ApplicationController
  def save
    # ruleid: berite.ruby.cookie-insecure
    cookies[:remember] = { value: token, secure: false }
    # ok: berite.ruby.cookie-insecure
    cookies[:theme] = { value: params[:theme], secure: true }
  end
end

class App < Roda
  # ruleid: berite.ruby.cookie-insecure
  plugin :sessions, secret: ENV.fetch("SESSION_SECRET"), secure: false
  # ok: berite.ruby.cookie-insecure
  plugin :sessions, secret: ENV.fetch("SESSION_SECRET")
end

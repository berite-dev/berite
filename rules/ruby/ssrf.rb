# Test cases for berite.ruby.ssrf (opengrep --test). AGPL-3.0, see LICENSE.
require "net/http"
require "open-uri"

class AvatarsController < ApplicationController
  def fetch
    url = params[:avatar_url]
    # ruleid: berite.ruby.ssrf
    body = Net::HTTP.get(URI(url))
    # ruleid: berite.ruby.ssrf
    image = URI.open(params[:image]).read
    # ruleid: berite.ruby.ssrf
    resp = HTTParty.get(request.headers["X-Callback"])
    # ruleid: berite.ruby.ssrf
    conn = Faraday.new(url: params[:endpoint])
    # ok: berite.ruby.ssrf
    profile = HTTParty.get("https://api.example.com/users/#{params[:id]}")
    # ok: berite.ruby.ssrf
    status = Net::HTTP.get(URI("https://status.example.com/health"))
    # ruleid: berite.ruby.ssrf
    Net::HTTP.get(URI(request.env["HTTP_X_PING_URL"]))
    # ok: berite.ruby.ssrf
    Net::HTTP.get(URI(request.env["app.tenant"].endpoint))
    render json: [body, image, resp, conn, profile, status]
  end
end

class Hooks < Roda
  route do |r|
    r.post "test" do
      # ruleid: berite.ruby.ssrf
      RestClient.post(typecast_params.str("hook_url"), { ping: true }.to_json)
    end
  end
end

# a block's or a lambda's own parameter named params is not the request's params
class LocalParams
  def run(items)
    # ok: berite.ruby.ssrf
    items.each { |params| URI.open(params[:image]).read }
    # ok: berite.ruby.ssrf
    handler = ->(params) { URI.open(params[:image]).read }
    # ruleid: berite.ruby.ssrf
    other = ->(item) { URI.open(params[:image]).read }
  end
end

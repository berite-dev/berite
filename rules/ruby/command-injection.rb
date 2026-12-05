# Test cases for berite.ruby.command-injection (opengrep --test). AGPL-3.0, see LICENSE.
require "open3"
require "net/ssh"

class ToolsController < ApplicationController
  def ping
    host = params[:host]
    # ruleid: berite.ruby.command-injection
    system("ping -c 1 #{host}")
    # ruleid: berite.ruby.command-injection
    out = `nslookup #{params[:name]}`
    # ruleid: berite.ruby.command-injection
    out2 = %x(whois #{params[:domain]})
    # ruleid: berite.ruby.command-injection
    stdout, status = Open3.capture2("dig " + params[:domain])
    # ruleid: berite.ruby.command-injection
    IO.popen("traceroute #{host}") { |io| io.read }
    # ruleid: berite.ruby.command-injection
    data = open(params[:source]).read
    # ok: berite.ruby.command-injection
    system("ping", "-c", "1", host)
    # ok: berite.ruby.command-injection
    stdout2, _ = Open3.capture2("dig", params[:domain])
    # ok: berite.ruby.command-injection
    system("ping -c 1 #{host.shellescape}")
    # ok: berite.ruby.command-injection
    system("ping -c #{params[:count].to_i} example.com")
    # ok: berite.ruby.command-injection
    system("uptime")
    render plain: [out, out2, stdout, stdout2, data].join
  end

  def archive
    # ruleid: berite.ruby.command-injection
    Net::SSH.start("backup.internal", "deploy") { |ssh| ssh.exec!("tar czf /tmp/#{params[:name]}.tgz /srv/data") }
  end
end

class Ops < Roda
  route do |r|
    r.post "restart", String do |unit|
      # ruleid: berite.ruby.command-injection
      vm.sshable.cmd("sudo systemctl restart #{unit}")
      # ok: berite.ruby.command-injection
      vm.sshable.cmd("sudo systemctl restart :unit", unit: unit)
      # ruleid: berite.ruby.command-injection
      spawn("logger restarted #{typecast_params.str("note")}")
    end
  end
end

# a block's or a lambda's own parameter named params is not the request's params
class LocalParams
  def run(items)
    # ok: berite.ruby.command-injection
    items.each { |params| Open3.capture2("dig " + params[:domain]) }
    # ok: berite.ruby.command-injection
    handler = ->(params) { Open3.capture2("dig " + params[:domain]) }
    # ruleid: berite.ruby.command-injection
    other = ->(item) { Open3.capture2("dig " + params[:domain]) }
  end
end

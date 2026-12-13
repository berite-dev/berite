# Test cases for berite.ruby.ssh-command-built (opengrep --test). AGPL-3.0, see LICENSE.
class DiskProbe
  MOUNT = "/var/lib/data"

  def usage(host, dir)
    Net::SSH.start(host, "ops") do |ssh|
      # ruleid: berite.ruby.ssh-command-built
      ssh.exec!("df -h #{dir}")
      # ok: berite.ruby.ssh-command-built
      ssh.exec!("df -h #{dir.shellescape}")
      # ok: berite.ruby.ssh-command-built
      ssh.exec!("df -h #{MOUNT}")
      # ok: berite.ruby.ssh-command-built
      ssh.exec!("uptime")
    end
  end

  def resize(vm, size)
    # ruleid: berite.ruby.ssh-command-built
    vm.sshable.cmd("sudo resize2fs /dev/vdb #{size}")
    # ok: berite.ruby.ssh-command-built
    vm.sshable.cmd("sudo resize2fs /dev/vdb :size", size: size)
    # ok: berite.ruby.ssh-command-built
    vm.sshable.cmd("sudo resize2fs /dev/vdb #{size.to_i}G")
  end
end

# request data is command-injection's finding; a value from elsewhere in the same action is still this rule's
class DisksController < ApplicationController
  def show
    dir = Setting.data_dir
    Net::SSH.start(Setting.host, "ops") do |ssh|
      # ok: berite.ruby.ssh-command-built
      ssh.exec!("df -h #{params[:dir]}")
      # ruleid: berite.ruby.ssh-command-built
      ssh.exec!("df -h #{dir}")
    end
  end
end

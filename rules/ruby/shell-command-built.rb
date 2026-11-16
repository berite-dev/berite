# Test cases for berite.ruby.shell-command-built (opengrep --test). AGPL-3.0, see LICENSE.
class Backup
  BIN = "/usr/bin/pg_dump"

  def run(db_name, target)
    # ruleid: berite.ruby.shell-command-built
    system("pg_dump #{db_name} > #{target}")
    # ok: berite.ruby.shell-command-built
    out = `du -sh /srv`
    # ruleid: berite.ruby.shell-command-built
    Open3.capture3("gzip -9 #{target}")
    # ok: berite.ruby.shell-command-built
    system("pg_dump #{db_name.shellescape} > #{Shellwords.escape(target)}")
    # ok: berite.ruby.shell-command-built
    system("#{BIN} --version")
    # ok: berite.ruby.shell-command-built
    system("pg_dump", db_name, "-f", target)
    # ok: berite.ruby.shell-command-built
    Open3.capture3("gzip", "-9", target)
    out
  end
end

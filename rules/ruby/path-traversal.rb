# Test cases for berite.ruby.path-traversal (opengrep --test). AGPL-3.0, see LICENSE.
class DownloadsController < ApplicationController
  ROOT = Rails.root.join("storage", "exports")

  def show
    # ruleid: berite.ruby.path-traversal
    send_file "#{ROOT}/#{params[:file]}"
    # ruleid: berite.ruby.path-traversal
    data = File.read(File.join(ROOT, params[:file]))
    # ruleid: berite.ruby.path-traversal
    File.open("uploads/" + params[:name], "wb") { |f| f.write(request.body.read) }
    # ruleid: berite.ruby.path-traversal
    FileUtils.rm_rf(params[:dir])
    # ok: berite.ruby.path-traversal
    send_file File.join(ROOT, File.basename(params[:file]))
    # ok: berite.ruby.path-traversal
    report = File.read(ROOT.join("report-#{params[:id].to_i}.csv"))
    # ok: berite.ruby.path-traversal
    readme = File.read("README.md")
    render plain: [data, report, readme].join
  end
end

class Files < Roda
  route do |r|
    r.get "raw", String do |name|
      # ruleid: berite.ruby.path-traversal
      r.send_file(File.join("/srv/files", name))
    end
  end
end

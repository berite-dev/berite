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

# a local variable named params, read from a host-side file, is not request params
class HostSetup
  def bind_devices(vp)
    params = JSON.parse(File.read(vp.prep_json))
    params.fetch("devices", []).each do |_dev|
      # ok: berite.ruby.path-traversal
      File.write("/sys/bus/pci/devices/#{params["gpu"]}/driver_override", "vfio-pci")
    end
  end
end

class ExportsController < ApplicationController
  def show
    params = request.params
    # ruleid: berite.ruby.path-traversal
    send_file params["file"]
  end
end

# a block's own parameter named params (the host side passing its own config around) is not request params
class VmSetup
  def storage_volumes(storage_params)
    # ok: berite.ruby.path-traversal
    storage_params.map { |params| File.read(params[:path]) }
    storage_params.each_with_index do |params, i|
      # ok: berite.ruby.path-traversal
      File.read(params[:path])
    end
  end
end

# inside a block with other parameters, params is still the request's
class DownloadsController < ApplicationController
  def show
    items.each do |item|
      # ruleid: berite.ruby.path-traversal
      File.read(params[:path])
    end
    # ruleid: berite.ruby.path-traversal
    items.map { |item| File.read(params[:path]) }
  end
end

# a block's or a lambda's own parameter named params is not the request's params
class LocalParams
  def run(items)
    # ok: berite.ruby.path-traversal
    items.each { |params| File.read(params[:path]) }
    # ok: berite.ruby.path-traversal
    handler = ->(params) { File.read(params[:path]) }
    # ruleid: berite.ruby.path-traversal
    other = ->(item) { File.read(params[:path]) }
  end
end

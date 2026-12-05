# Test cases for berite.ruby.unsafe-reflection (opengrep --test). AGPL-3.0, see LICENSE.
class ExportsController < ApplicationController
  FORMATS = { "pdf" => PdfExport, "csv" => CsvExport }.freeze

  def create
    # ruleid: berite.ruby.unsafe-reflection
    exporter = params[:kind].constantize.new(current_user)
    # ruleid: berite.ruby.unsafe-reflection
    klass = Object.const_get(params[:kind].camelize)
    # ruleid: berite.ruby.unsafe-reflection
    value = current_user.send(params[:field])
    # ok: berite.ruby.unsafe-reflection
    chosen = FORMATS.fetch(params[:format]).new(current_user)
    # ok: berite.ruby.unsafe-reflection
    name = current_user.public_send(:display_name)
    render json: [exporter, klass, value, chosen, name]
  end
end

class Api < Roda
  route do |r|
    r.get "stat", String do |metric|
      # ruleid: berite.ruby.unsafe-reflection
      Stats.public_send(metric)
    end
    r.get "report" do
      kind = typecast_params.str("kind")
      raise "unknown report" unless REPORT_KINDS.include?(kind)
      # ok: berite.ruby.unsafe-reflection
      Reports.const_get(kind).new
    end
    r.get "job" do
      job = typecast_params.str("job")
      Jobs.validate_name!(job)
      # ok: berite.ruby.unsafe-reflection
      Jobs.const_get(job).perform
    end
  end
end

opts = {}
OptionParser.new do |o|
  o.on("--stage STAGE", String, "stage") do |stage|
    # ok: berite.ruby.unsafe-reflection
    send("run_#{stage}")
  end
end.parse!

# a block's or a lambda's own parameter named params is not the request's params
class LocalParams
  def run(items)
    # ok: berite.ruby.unsafe-reflection
    items.each { |params| Object.const_get(params[:kind]) }
    # ok: berite.ruby.unsafe-reflection
    handler = ->(params) { Object.const_get(params[:kind]) }
    # ruleid: berite.ruby.unsafe-reflection
    other = ->(item) { Object.const_get(params[:kind]) }
  end
end

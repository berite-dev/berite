# Test cases for berite.ruby.sql-string-built (opengrep --test). AGPL-3.0, see LICENSE.
class Report
  LIMIT = 50

  def self.by_owner(owner, sort)
    # ruleid: berite.ruby.sql-string-built
    DB["SELECT * FROM reports WHERE owner = '#{owner}'"].all
    # ruleid: berite.ruby.sql-string-built
    DB[:reports].where(Sequel.lit("title ILIKE '%#{owner}%'")).all
    # ruleid: berite.ruby.sql-string-built
    Report.where("owner = '#{owner}'").order(sort)
    # ruleid: berite.ruby.sql-string-built
    ActiveRecord::Base.connection.execute("UPDATE reports SET seen = true WHERE owner = '#{owner}'")
    # ok: berite.ruby.sql-string-built
    DB["SELECT * FROM reports WHERE owner = ? LIMIT #{LIMIT}", owner].all
    # ok: berite.ruby.sql-string-built
    DB[:reports].where(Sequel.lit("id > #{owner.to_i}")).all
    # ok: berite.ruby.sql-string-built
    Report.where("owner = #{DB.literal(owner)}")
    # ok: berite.ruby.sql-string-built
    Report.find_by_sql("SELECT * FROM #{Report.table_name} WHERE owner = ?", owner)
    # ok: berite.ruby.sql-string-built
    DB[:reports].where(owner: owner).all
    # ok: berite.ruby.sql-string-built
    DB[:"reports_#{sort}"].count
  end
end

# request data is sql-injection's finding; a value from elsewhere in the same action is still this rule's
class ReportsController < ApplicationController
  def index
    owner = Setting.default_owner
    # ok: berite.ruby.sql-string-built
    @mine = Report.where("owner = '#{params[:owner]}'")
    # ruleid: berite.ruby.sql-string-built
    @theirs = Report.where("owner = '#{owner}'")
  end
end

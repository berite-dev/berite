# Test cases for berite.ruby.sql-injection (opengrep --test). AGPL-3.0, see LICENSE.
class OrdersController < ApplicationController
  def index
    # ruleid: berite.ruby.sql-injection
    @orders = Order.where("status = '#{params[:status]}'")
    # ruleid: berite.ruby.sql-injection
    @sorted = Order.order(params[:sort])
    # ruleid: berite.ruby.sql-injection
    @raw = Order.find_by_sql("SELECT * FROM orders WHERE note LIKE '%" + params[:q] + "%'")
    # ruleid: berite.ruby.sql-injection
    ActiveRecord::Base.connection.execute("DELETE FROM carts WHERE token = '#{cookies[:cart]}'")
    # ok: berite.ruby.sql-injection
    @mine = Order.where("status = ?", params[:status])
    # ok: berite.ruby.sql-injection
    @kw = Order.where(status: params[:status])
    # ok: berite.ruby.sql-injection
    @hash = Order.where({ status: params[:status] })
    # ok: berite.ruby.sql-injection
    @arr = Order.where(["status = ? AND total > ?", params[:status], 10])
    # ok: berite.ruby.sql-injection
    @num = Order.where("total > #{params[:min].to_i}")
    # ok: berite.ruby.sql-injection
    @fixed = Order.order(:created_at)
    render json: [@orders, @sorted, @raw, @mine, @kw, @hash, @arr, @num, @fixed]
  end

  def search
    term = params[:term]
    # ruleid: berite.ruby.sql-injection
    Order.connection.select_all("SELECT id FROM orders WHERE ref = '#{term}'")
    # ok: berite.ruby.sql-injection
    Order.where("ref = #{Order.connection.quote(term)}")
  end
end

class Shop < Roda
  route do |r|
    r.get "items" do
      name = typecast_params.str("name")
      # ruleid: berite.ruby.sql-injection
      DB["SELECT * FROM items WHERE name = '#{name}'"].all
      # ruleid: berite.ruby.sql-injection
      DB[:items].where(Sequel.lit("name LIKE '%#{r.params["q"]}%'")).all
      # ruleid: berite.ruby.sql-injection
      DB.run("UPDATE items SET seen = true WHERE name = '#{name}'")
      # ok: berite.ruby.sql-injection
      DB["SELECT * FROM items WHERE name = ?", name].all
      # ok: berite.ruby.sql-injection
      DB[:items].where(name: name).all
      # ok: berite.ruby.sql-injection
      DB[:items].where(Sequel.lit("id = ?", typecast_params.str("id"))).all
      # ok: berite.ruby.sql-injection
      DB[:items].where(Sequel.lit("id = #{typecast_params.pos_int("id")}")).all
      # ok: berite.ruby.sql-injection
      DB[:items].where(Sequel[{name:}] | {sku: name}).all
    end

    r.on "tags", String do |tag|
      # ruleid: berite.ruby.sql-injection
      DB.fetch("SELECT * FROM tags WHERE slug = '#{tag}'").all
    end
  end
end

module Reports
  # params here is the method's own argument, not the request
  def self.monthly(params)
    # ok: berite.ruby.sql-injection
    DB["SELECT * FROM reports WHERE month = '#{params[:month]}'"].all
  end
end

# a block's or a lambda's own parameter named params is not the request's params
class LocalParams
  def run(items)
    # ok: berite.ruby.sql-injection
    items.each { |params| Order.order(params[:sort]) }
    # ok: berite.ruby.sql-injection
    handler = ->(params) { Order.order(params[:sort]) }
    # ruleid: berite.ruby.sql-injection
    other = ->(item) { Order.order(params[:sort]) }
  end
end

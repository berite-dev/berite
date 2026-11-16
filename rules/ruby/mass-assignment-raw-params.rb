# Test cases for berite.ruby.mass-assignment-raw-params (opengrep --test). AGPL-3.0, see LICENSE.
class App < Roda
  route do |r|
    r.post "notes" do
      # ruleid: berite.ruby.mass-assignment-raw-params
      note = Note.new(r.params)
      # ruleid: berite.ruby.mass-assignment-raw-params
      note.set(r.params["note"])
      # ruleid: berite.ruby.mass-assignment-raw-params
      DB[:notes].insert(r.POST)
      # ok: berite.ruby.mass-assignment-raw-params
      note.set_fields(r.params, %w[title body])
      # ok: berite.ruby.mass-assignment-raw-params
      filter = URI(r.params["q"])
      # ok: berite.ruby.mass-assignment-raw-params
      note.update(title: typecast_params.nonempty_str("title"))
      note.save_changes
    end
  end
end

class PostsController < ApplicationController
  def update
    # ruleid: berite.ruby.mass-assignment-raw-params
    Post.find(params[:id]).update(params[:post].to_unsafe_h)
    # ok: berite.ruby.mass-assignment-raw-params
    Post.find(params[:id]).update(params.require(:post).permit(:title))
  end
end

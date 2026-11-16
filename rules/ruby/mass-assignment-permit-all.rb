# Test cases for berite.ruby.mass-assignment-permit-all (opengrep --test). AGPL-3.0, see LICENSE.
class ProfilesController < ApplicationController
  def update
    # ruleid: berite.ruby.mass-assignment-permit-all
    current_user.profile.update(params.require(:profile).permit!)
  end

  def create
    # ok: berite.ruby.mass-assignment-permit-all
    Profile.create(params.require(:profile).permit(:bio, :website))
  end
end

# ruleid: berite.ruby.mass-assignment-permit-all
ActionController::Parameters.permit_all_parameters = true

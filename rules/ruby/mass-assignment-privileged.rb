# Test cases for berite.ruby.mass-assignment-privileged (opengrep --test). AGPL-3.0, see LICENSE.
class MembersController < ApplicationController
  def member_params
    # ruleid: berite.ruby.mass-assignment-privileged
    params.require(:member).permit(:nickname, :avatar, :role)
  end

  def signup_params
    # ruleid: berite.ruby.mass-assignment-privileged
    params.require(:member).permit(:email, :password, :is_admin)
  end

  def team_params
    # ruleid: berite.ruby.mass-assignment-privileged
    params.require(:team).permit(:name, role_ids: [])
  end

  def safe_params
    # ok: berite.ruby.mass-assignment-privileged
    params.require(:member).permit(:nickname, :avatar, :bio)
  end
end

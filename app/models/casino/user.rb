
class CASino::User < ActiveRecord::Base
  serialize :extra_attributes, Hash

  has_many :ticket_granting_tickets
  has_many :two_factor_authenticators
  has_many :login_attempts

  def active_two_factor_authenticator
    self.two_factor_authenticators.where(active: true).first
  end

  def two_factor_enabled?
    values = extra_attributes || {}
    value =  values[:two_factor_enabled]
    value == true
  end

  def otp_locked?(now = Time.current)
    otp_locked_until.present? && otp_locked_until > now
  end

  def otp_lock_remaining_minutes(now = Time.current)
    return 0 unless otp_locked?(now)

    ((otp_locked_until - now) / 60.0).ceil
  end
end

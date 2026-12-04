require 'active_support/configurable'
require 'casino/engine'

module CASino
  include ActiveSupport::Configurable
  mattr_accessor :app_user_class_name
  self.app_user_class_name = "User"

  def self.app_user_class
    app_user_class_name.constantize
  end

  defaults = {
    authenticators: HashWithIndifferentAccess.new,
    password_rate_limit: {
      enabled: true,
      redis_url: nil,
      key_secret: nil,
      account_limit: 10,
      ip_limit: 50,
      account_ip_limit: 5,
      window: 900,
      lockout: 900,
      reservation_timeout: 30
    },
    require_service_rules: false,
    logger: Rails.logger,
    frontend: HashWithIndifferentAccess.new(
      sso_name: 'CASino',
      sso_issuer: 'CASINO (CFM)',
      footer_text: 'Powered by <a href="http://rbcas.com/">CASino</a>'
    ),
    implementors: HashWithIndifferentAccess.new(
      login_ticket: nil,
      proxy_granting_ticket: nil,
      proxy_ticket: nil,
      service_rule: nil,
      service_ticket: nil,
      ticket_granting_ticket: nil,
      two_factor_authenticator: nil,
      user: nil
    ),
    auth_token_ticket: {
      lifetime: 60
    },
    login_ticket: {
      lifetime: 600
    },
    ticket_granting_ticket: {
      lifetime: 86400,
      lifetime_long_term: 864000
    },
    service_ticket: {
      lifetime_unconsumed: 300,
      lifetime_consumed: 86400,
      single_sign_out_notification: {
        timeout: 5
      }
    },
    proxy_ticket: {
      lifetime_unconsumed: 300,
      lifetime_consumed: 86400
    },
    two_factor_authenticator: {
      timeout: 180,
      lifetime_inactive: 300,
      drift: 30
    }
  }

  self.config.merge! defaults.deep_dup
end

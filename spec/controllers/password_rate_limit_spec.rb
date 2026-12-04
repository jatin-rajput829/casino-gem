require 'spec_helper'

describe CASino::SessionsController do
  let(:limiter) { double('password limiter', reserve: nil, finish: nil, close: nil) }
  let(:credentials) { { username: 'alice', password: 'password' } }
  let(:result) { { authenticator: 'static', user_data: { username: 'alice' } } }

  before do
    CASino.config.password_rate_limit[:enabled] = true
    allow(controller).to receive(:params).and_return(credentials)
    allow(controller.request).to receive(:remote_ip).and_return('192.0.2.1')
    allow(CASino::PasswordRateLimiter).to receive(:new).and_return(limiter)
    allow(controller).to receive(:show_login_error)
    allow(controller).to receive(:log_failed_login)
    allow(controller).to receive(:sign_in)
  end

  it 'reserves before checking a password and passes successful results to the existing sign-in flow' do
    expect(limiter).to receive(:reserve).ordered.and_return(nil)
    expect(controller).to receive(:validate_login_credentials).with('alice', 'password').ordered.and_return(result)
    expect(limiter).to receive(:finish).with(:success).ordered
    expect(controller).to receive(:sign_in).with(result, long_term: nil, credentials_supplied: true).ordered
    controller.create
  end

  it 'records a failed password after verification' do
    expect(CASino::PasswordRateLimiter).to receive(:new)
      .with(CASino.config.password_rate_limit, 'alice', '192.0.2.1').and_return(limiter)
    allow(controller).to receive(:validate_login_credentials).and_return(nil)
    expect(limiter).to receive(:finish).with(:failure)
    expect(controller).to receive(:log_failed_login).with('alice')
    expect(controller).to receive(:show_login_error).with(I18n.t('login_credential_acceptor.invalid_login_credentials'))
    controller.create
  end

  it 'still creates only a pending session for a user requiring two-factor authentication' do
    user = double('user', active_two_factor_authenticator: double('factor'))
    ticket = double('ticket', id: 12, user: user, awaiting_two_factor_authentication?: true)
    browser_session = {}
    browser_cookies = {}
    allow(controller).to receive(:validate_login_credentials).and_return(result)
    allow(controller).to receive(:sign_in).and_call_original
    allow(controller).to receive(:acquire_ticket_granting_ticket).and_return(ticket)
    allow(controller).to receive(:reset_session)
    allow(controller).to receive(:session).and_return(browser_session)
    allow(controller).to receive(:cookies).and_return(browser_cookies)
    expect(controller).not_to receive(:set_tgt_cookie)
    expect(controller).to receive(:render).with('casino/sessions/validate_otp')
    controller.create
    expect(browser_session[:pending_tgt_id]).to eq(12)
    expect(browser_session[:pending_credentials_supplied]).to eq(true)
    expect(browser_cookies[:tgt]).to be_nil
  end

  it 'shows a generic retry message without verifying a password when limited' do
    response = double('response', headers: {})
    flash = ActionDispatch::Flash::FlashHash.new
    allow(controller).to receive(:response).and_return(response)
    allow(controller).to receive(:flash).and_return(flash)
    allow(controller).to receive(:show_login_error).and_call_original
    allow(limiter).to receive(:reserve).and_return(20)
    expect(controller).not_to receive(:validate_login_credentials)
    expect(limiter).not_to receive(:finish)
    expect(controller).to receive(:render).with(:new, status: :forbidden)
    controller.create
    expect(flash[:error]).to eq(I18n.t('login_credential_acceptor.too_many_attempts'))
    expect(response.headers['Retry-After']).to eq('20')
  end

  it 'does not count authenticator errors as password failures' do
    authenticator = double('authenticator')
    allow(authenticator).to receive(:validate).and_raise(CASino::Authenticator::AuthenticatorError, 'unavailable')
    allow(controller).to receive(:authenticators).and_return('backend' => authenticator)
    expect(limiter).to receive(:finish).with(:cancel)
    controller.create
  end

  it 'releases the reservation when password verification raises' do
    allow(controller).to receive(:validate_login_credentials).and_raise(IOError)
    expect(limiter).to receive(:finish).with(:cancel)
    expect { controller.create }.to raise_error(IOError)
  end

  it 'rejects malformed inputs without reserving or verifying' do
    credentials[:username] = ['alice']
    expect(CASino::PasswordRateLimiter).not_to receive(:new)
    expect(controller).not_to receive(:validate_login_credentials)
    controller.create
  end

  it 'fails closed when the backend cannot be initialized' do
    allow(CASino::PasswordRateLimiter).to receive(:new).and_raise(CASino::PasswordRateLimiter::BackendError)
    expect(controller).not_to receive(:validate_login_credentials)
    expect(controller).to receive(:render).with(plain: 'Authentication temporarily unavailable', status: :service_unavailable)
    controller.create
  end

  it 'fails closed rather than signing in when recording the result fails' do
    allow(controller).to receive(:validate_login_credentials).and_return(result)
    allow(limiter).to receive(:finish).and_raise(CASino::PasswordRateLimiter::BackendError)
    expect(controller).not_to receive(:sign_in)
    expect(controller).to receive(:render).with(plain: 'Authentication temporarily unavailable', status: :service_unavailable)
    controller.create
  end

  it 'retains the original flow when the limiter is disabled' do
    CASino.config.password_rate_limit[:enabled] = false
    expect(CASino::PasswordRateLimiter).not_to receive(:new)
    expect(controller).to receive(:validate_login_credentials).and_return(result)
    expect(controller).to receive(:sign_in).with(result, long_term: nil, credentials_supplied: true)
    controller.create
  end

  it 'does not consult the password limiter during failed OTP verification' do
    user = double('user', reload: nil, otp_lock_remaining_minutes: 0, active_two_factor_authenticator: nil)
    ticket = double('ticket', user: user, reload: nil, awaiting_two_factor_authentication?: true, expired?: false)
    controller.instance_variable_set(:@ticket_granting_ticket, ticket)
    allow(user).to receive(:with_lock).and_yield
    allow(CASino::TwoFactorOtpVerifier).to receive(:verify!).and_return(false)
    allow(controller).to receive(:create_login_attempt)
    allow(controller).to receive(:render)
    expect(CASino::PasswordRateLimiter).not_to receive(:new)
    controller.validate_otp
    expect(CASino::TwoFactorOtpVerifier).to have_received(:verify!)
  end

  it 'completes two-factor sign-in after a valid OTP without touching password counters' do
    user = double('user', active_two_factor_authenticator: double('factor'))
    ticket = double('ticket', user: user, reload: nil, awaiting_two_factor_authentication?: true, expired?: false)
    controller.instance_variable_set(:@ticket_granting_ticket, ticket)
    allow(user).to receive(:with_lock).and_yield
    allow(CASino::TwoFactorOtpVerifier).to receive(:verify!).and_return(true)
    expect(ticket).to receive(:update!).with(hash_including(awaiting_two_factor_authentication: false))
    expect(controller).to receive(:complete_two_factor_sign_in).with(ticket)
    expect(CASino::PasswordRateLimiter).not_to receive(:new)
    controller.validate_otp
  end
end

describe CASino::AuthTokensController do
  it 'does not treat password parameters as a valid signed token' do
    allow(controller).to receive(:params).and_return(username: 'alice', password: 'password', at: '', ats: '')
    expect(controller).not_to receive(:sign_in)
    expect(controller).to receive(:redirect_to_login)
    controller.login
  end
end

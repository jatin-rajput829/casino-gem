require 'spec_helper'

describe CASino::PasswordRateLimiter do
  let(:config) do
    {
      key_secret: 'x' * 32, account_limit: 10, ip_limit: 50, account_ip_limit: 5,
      window: 60, lockout: 30, reservation_timeout: 10
    }
  end
  let(:client) { double('redis', close: nil) }

  def limiter(username, ip)
    described_class.new(config, username, ip, client)
  end

  it 'normalizes identifiers and IPv4-mapped addresses without exposing them in keys' do
    first = limiter('  STRAßE@example.org ', '::ffff:192.0.2.1')
    second = limiter('strasse@example.org', '192.0.2.1')
    expect(first.instance_variable_get(:@keys)).to eq(second.instance_variable_get(:@keys))
    expect(first.instance_variable_get(:@keys).join).not_to include('strasse', '192.0.2.1')
  end

  it 'groups IPv6 addresses by /64' do
    expect(limiter('alice', '2001:db8::1').instance_variable_get(:@keys))
      .to eq(limiter('alice', '2001:db8::2').instance_variable_get(:@keys))
    expect(limiter('alice', '2001:db8::1').instance_variable_get(:@keys)[3])
      .not_to eq(limiter('alice', '2001:db8:0:1::1').instance_variable_get(:@keys)[3])
  end

  it 'fails closed on Redis errors and invalid responses' do
    allow(client).to receive(:eval).and_raise(Redis::CannotConnectError)
    expect { limiter('alice', '192.0.2.1').reserve }.to raise_error(described_class::BackendError)
    allow(client).to receive(:eval).and_return(nil)
    expect { limiter('alice', '192.0.2.1').reserve }.to raise_error(described_class::BackendError)
  end

  it 'fails closed if a reservation expires during password verification' do
    allow(client).to receive(:eval).and_return(0)
    expect { limiter('alice', '192.0.2.1').finish(:success) }.to raise_error(described_class::BackendError)
  end

  it 'rejects incomplete or invalid security configuration' do
    config[:key_secret] = nil
    expect { limiter('alice', '192.0.2.1') }.to raise_error(described_class::BackendError)
    config[:key_secret] = 'x' * 32
    config[:account_limit] = 0
    expect { limiter('alice', '192.0.2.1') }.to raise_error(described_class::BackendError)
  end
end

describe 'Password rate limiter Redis integration' do
  let(:url) { ENV['CASINO_TEST_REDIS_URL'] }
  let(:secret) { SecureRandom.hex(32) }
  let(:config) do
    {
      key_secret: secret, redis_url: url, account_limit: 3, ip_limit: 4, account_ip_limit: 2,
      window: 60, lockout: 30, reservation_timeout: 10
    }
  end
  let(:redis) { Redis.new(url: url) }
  let(:keys) { [] }

  before do
    skip 'Set CASINO_TEST_REDIS_URL to an isolated Redis instance to run integration tests' unless url
  end

  after do
    if url
      redis.del(*keys.uniq) unless keys.empty?
      redis.close
    end
  end

  def limiter(username = 'alice', ip = '192.0.2.1')
    instance = CASino::PasswordRateLimiter.new(config, username, ip)
    keys.concat(instance.instance_variable_get(:@keys))
    instance
  end

  def attempt(username = 'alice', ip = '192.0.2.1', outcome = :failure)
    instance = limiter(username, ip)
    retry_after = instance.reserve
    instance.finish(outcome) unless retry_after
    retry_after
  ensure
    instance.close if instance
  end

  it 'permits the maximum failures, blocks the next request, and retries after expiry' do
    expect(attempt).to be_nil
    expect(attempt).to be_nil
    expect(attempt).to be_between(1, 30)
    instance = limiter
    lock = instance.instance_variable_get(:@keys)[7]
    redis.pexpireat(lock, 1)
    expect(attempt('alice', '192.0.2.1', :success)).to be_nil
    instance.close
  end

  it 'limits distributed attempts against both existing and unknown identifiers identically' do
    %w[alice nonexistent].each do |name|
      expect(attempt(name, '192.0.2.1')).to be_nil
      expect(attempt(name, '192.0.2.2')).to be_nil
      expect(attempt(name, '192.0.2.3')).to be_nil
      expect(attempt(name, '192.0.2.4')).to be_between(1, 30)
    end
  end

  it 'limits one IP attacking multiple accounts' do
    %w[a b c d].each { |name| expect(attempt(name)).to be_nil }
    expect(attempt('e')).to be_between(1, 30)
  end

  it 'applies the same IP lock across addresses in an IPv6 /64' do
    %w[a b c d].each { |name| expect(attempt(name, '2001:db8::1')).to be_nil }
    expect(attempt('e', '2001:db8::2')).to be_between(1, 30)
    expect(attempt('e', '2001:db8:0:1::1')).to be_nil
  end

  it 'clears only the successful account/IP pair, preserving account and IP failures' do
    expect(attempt('alice', '192.0.2.1')).to be_nil
    expect(attempt('alice', '192.0.2.2')).to be_nil
    expect(attempt('alice', '192.0.2.1', :success)).to be_nil
    expect(attempt('alice', '192.0.2.1')).to be_nil
    expect(attempt('alice', '192.0.2.3')).to be_between(1, 30)
  end

  it 'expires failure counters and reservations' do
    expect(attempt).to be_nil
    instance = limiter
    failure_keys = instance.instance_variable_get(:@keys).values_at(0, 3, 6)
    expect(failure_keys.map { |key| redis.pttl(key) }).to all(be_between(1, 60_000))
    failure_keys.each { |key| redis.pexpireat(key, 1) }
    expect(attempt).to be_nil
    expect(attempt).to be_nil
    expect(attempt).to be_between(1, 30)
    instance.close
  end

  it 'does not count cancelled authentication or permit expired reservations to succeed' do
    expect(attempt('alice', '192.0.2.1', :cancel)).to be_nil
    expect(attempt).to be_nil
    instance = limiter
    expect(instance.reserve).to be_nil
    instance.instance_variable_get(:@keys).values_at(2, 5, 8).each { |key| redis.del(key) }
    expect { instance.finish(:success) }.to raise_error(CASino::PasswordRateLimiter::BackendError)
    instance.close
  end

  it 'counts a failed verification even when its reservation expired' do
    instance = limiter
    expect(instance.reserve).to be_nil
    instance.instance_variable_get(:@keys).values_at(2, 5, 8).each { |key| redis.pexpireat(key, 1) }
    expect { instance.finish(:failure) }.to raise_error(CASino::PasswordRateLimiter::BackendError)
    instance.close
    expect(attempt).to be_nil
    expect(attempt).to be_between(1, 30)
  end

  it 'enforces the reservation limit across concurrent clients' do
    config[:account_ip_limit] = 5
    config[:account_limit] = 5
    config[:ip_limit] = 5
    ready = Queue.new
    release = Queue.new
    instances = 20.times.map { limiter }
    threads = instances.map do |instance|
      Thread.new do
        result = instance.reserve
        ready << result
        release.pop
        instance.finish(:failure) unless result
      ensure
        instance.close
      end
    end
    results = instances.map { ready.pop }
    expect(results.count(&:nil?)).to eq(5)
    instances.size.times { release << true }
    threads.each(&:value)
    expect(attempt).to be_between(1, 30)
  ensure
    if threads
      threads.size.times { release << true }
      threads.each(&:join)
    end
  end
end

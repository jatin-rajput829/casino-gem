require 'redis'
require 'openssl'
require 'ipaddr'
require 'securerandom'
require 'uri'

class CASino::PasswordRateLimiter
  class BackendError < StandardError; end

  RESERVE = <<-LUA.freeze
    local now = redis.call('TIME')
    local ms = now[1] * 1000 + math.floor(now[2] / 1000)
    local retry = 0
    for i = 1, 3 do
      local base = (i - 1) * 3
      redis.call('ZREMRANGEBYSCORE', KEYS[base + 3], '-inf', ms)
      local ttl = redis.call('PTTL', KEYS[base + 2])
      if ttl > retry then retry = ttl end
      local failures = tonumber(redis.call('GET', KEYS[base + 1]) or '0')
      local pending = redis.call('ZCARD', KEYS[base + 3])
      if failures + pending >= tonumber(ARGV[i]) and ttl <= 0 then
        local first = redis.call('ZRANGE', KEYS[base + 3], 0, 0, 'WITHSCORES')
        local wait = first[2] and math.max(1, tonumber(first[2]) - ms) or 1000
        if wait > retry then retry = wait end
      end
    end
    if retry > 0 then return math.ceil(retry / 1000) end
    for i = 1, 3 do
      local key = KEYS[(i - 1) * 3 + 3]
      redis.call('ZADD', key, ms + tonumber(ARGV[4]), ARGV[5])
      redis.call('PEXPIRE', key, ARGV[4])
    end
    return 0
  LUA

  FINISH = <<-LUA.freeze
    local now = redis.call('TIME')
    local ms = now[1] * 1000 + math.floor(now[2] / 1000)
    local valid = true
    for i = 1, 3 do
      local score = redis.call('ZSCORE', KEYS[(i - 1) * 3 + 3], ARGV[1])
      if not score or tonumber(score) <= ms then valid = false end
    end
    for i = 1, 3 do
      redis.call('ZREM', KEYS[(i - 1) * 3 + 3], ARGV[1])
    end
    if not valid and ARGV[2] ~= 'failure' then return 0 end
    if ARGV[2] == 'success' then
      redis.call('DEL', KEYS[7])
    elseif ARGV[2] == 'failure' then
      for i = 1, 3 do
        local base = (i - 1) * 3
        local count = redis.call('INCR', KEYS[base + 1])
        if count == 1 then redis.call('PEXPIRE', KEYS[base + 1], ARGV[6]) end
        if count >= tonumber(ARGV[i + 2]) then
          redis.call('SET', KEYS[base + 2], '1', 'PX', ARGV[7])
          redis.call('DEL', KEYS[base + 1])
        end
      end
    end
    return valid and 1 or 0
  LUA

  def initialize(config, username, remote_ip, client = nil)
    @config = config
    @limits = [:account_limit, :ip_limit, :account_ip_limit].map { |key| positive_integer!(key) }
    @window = positive_integer!(:window) * 1000
    @lockout = positive_integer!(:lockout) * 1000
    @reservation_timeout = positive_integer!(:reservation_timeout) * 1000
    secret = config[:key_secret]
    raise BackendError, 'Missing rate limit key secret' unless secret.is_a?(String) && secret.bytesize >= 32
    raise BackendError, 'Missing rate limit Redis URL' unless client || config[:redis_url].is_a?(String) && !config[:redis_url].empty?

    account = username.unicode_normalize(:nfkd).downcase(:fold).gsub(/\p{Mn}/, '').strip
    ip = IPAddr.new(remote_ip).native
    ip = ip.mask(64) if ip.ipv6?
    identifiers = [account, ip.to_s, "#{account.bytesize}:#{account}:#{ip}"]
    @keys = identifiers.each_with_index.flat_map do |value, index|
      digest = OpenSSL::HMAC.hexdigest('SHA256', secret, "#{index}:#{value}")
      prefix = "casino:password-limit:{state}:#{index}:#{digest}"
      ["#{prefix}:failures", "#{prefix}:lock", "#{prefix}:pending"]
    end
    @token = SecureRandom.hex(16)
    @client = client || Redis.new(url: config[:redis_url], connect_timeout: 1, read_timeout: 1,
                                 write_timeout: 1, reconnect_attempts: 0)
  rescue IPAddr::InvalidAddressError, ArgumentError, URI::InvalidURIError, EncodingError => e
    raise BackendError, e.class.name
  end

  def reserve
    result = execute(RESERVE, @limits + [@reservation_timeout, @token])
    raise BackendError, 'Invalid rate limit response' unless result.is_a?(Integer) && result >= 0
    result == 0 ? nil : result
  end

  def finish(outcome)
    result = execute(FINISH, [@token, outcome.to_s] + @limits + [@window, @lockout])
    raise BackendError, 'Password verification reservation expired' unless result == 1
  end

  def close
    @client.close if @client
  rescue Redis::BaseError, IOError, SystemCallError, Timeout::Error
    Rails.logger.error('Password rate limiter connection close failed')
  end

  private

  def positive_integer!(key)
    value = @config[key]
    raise BackendError, "Invalid rate limit #{key}" unless value.is_a?(Integer) && value > 0
    value
  end

  def execute(script, arguments)
    @client.eval(script, keys: @keys, argv: arguments)
  rescue Redis::BaseError, IOError, SystemCallError, Timeout::Error => e
    raise BackendError, e.class.name
  end
end

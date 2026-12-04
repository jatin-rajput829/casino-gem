# CASino [![Build Status](https://secure.travis-ci.org/rbCAS/CASino.png?branch=master)](https://travis-ci.org/rbCAS/CASino) [![Coverage Status](https://coveralls.io/repos/rbCAS/CASino/badge.png?branch=master)](https://coveralls.io/r/rbCAS/CASino?branch=master)

CASino Rails Engine (used in CASinoApp).

It currently supports [CAS 1.0 and CAS 2.0](http://apereo.github.io/cas) as well as [CAS 3.1 Single Sign Out](https://wiki.jasig.org/display/CASUM/Single+Sign+Out).

## Setup

Please check our [documentation](http://casino.rbcas.com/) for setup and configuration instructions.

## Password attempt limiting

Password limiting is **disabled by default** for compatibility. Enable it only
after provisioning a shared Redis instance and installing the updated bundle:

```yaml
production:
  password_rate_limit:
    enabled: true
    redis_url: <%= ENV.fetch('CASINO_PASSWORD_LIMIT_REDIS_URL').inspect %>
    key_secret: <%= ENV.fetch('CASINO_PASSWORD_LIMIT_KEY_SECRET').inspect %>
    account_limit: 10
    ip_limit: 50
    account_ip_limit: 5
    window: 900
    lockout: 900
    reservation_timeout: 30
```

Set a unique, random secret of at least 32 bytes, identical on all application
instances; keep it separate from Redis and application credentials. Rotating it
clears the effective limits. These settings are merged with the defaults in
`config/cas.yml`; durations are in seconds and all limits and durations must be
positive integers. Use an authenticated, encrypted Redis connection where the
network is not trusted. All instances must use the same Redis primary and
configuration. Use a dedicated, monitored, capacity-provisioned Redis with
`noeviction`, appropriate persistence/failover and ACLs for EVAL, TIME, key,
string and sorted-set commands. Redis failover or data loss can lose recent
counters; asynchronous replica failover is not a strict security guarantee.
Avoid sharing Redis with applications that can alter these keys.
Configure Rails and upstream proxies to filter usernames, passwords, OTPs, login
tickets and authentication tokens from request logs; the existing application
logging configuration is not changed by enabling this feature.

### Configuration keys

| Key | Purpose |
| --- | --- |
| `enabled` | Enables password limiting. Defaults to `false`; an enabled limiter fails closed if Redis is unavailable. |
| `redis_url` | URL of the shared Redis primary used by all application instances. |
| `key_secret` | Secret used to HMAC account and IP identifiers in Redis keys; use the same random secret on every instance. |
| `account_limit` | Maximum failed verifications for one normalized account across all IPs during the window. |
| `ip_limit` | Maximum failed verifications from one IP, or IPv6 /64, across all accounts during the window. |
| `account_ip_limit` | Maximum failed verifications for one account and IP combination during the window. |
| `window` | Number of seconds that a failure counter remains active, starting with its first failure. |
| `lockout` | Number of seconds a scope is locked when its failure limit is reached. |
| `reservation_timeout` | Maximum seconds an in-flight password verification may hold a reservation. |

In-flight verifications also count against available capacity, so a request can
be temporarily delayed before a failure limit is reached. All durations are in
seconds; the limits and durations must be positive integers.

### Redis keys

Each account, IP, and account/IP pair has a separate set of keys. Their format
is `casino:password-limit:{state}:<scope>:<digest>:<kind>`: scope `0` is the
account, `1` the IP, and `2` the pair; the digest is an HMAC, not the raw
identifier. The `{state}` portion places keys in the same Redis hash slot.

| Kind | Purpose and expiration |
| --- | --- |
| `failures` | Counts failed verifications for that scope. Expires after `window` seconds or is removed when its limit causes a lock. A successful password also clears the corresponding account/IP pair's counter. |
| `lock` | Prevents new verifications for the scope until `lockout` seconds have passed. |
| `pending` | Holds expiring reservations for in-flight verifications, preventing concurrent requests from exceeding the limit. Entries are removed on completion or expire after `reservation_timeout`. |

The limiter atomically reserves space for in-flight verifications and counts
failed authenticator results independently by normalized account, client IP and
account/IP pair. A scope locks for `lockout` seconds after its configured
number of failures within `window`; the next request is rejected with a generic
retry message and a `Retry-After` header. The message does not identify which
scope was limited or whether an account exists. Successful password verification
clears only that account/IP pair's failures, not account-wide or IP-wide
failures or existing locks. This prevents a successful login from erasing
distributed attacks or a password spray. Reservations expire after
`reservation_timeout`; verification completing after that time fails closed,
so set it longer than the worst legitimate authenticator latency. If Redis or
configuration is unavailable, enabled password login fails closed with HTTP
503. Monitor this error and Redis availability.

Account keys use keyed HMACs of Unicode NFKD, case-folded, accent-stripped,
trimmed identifiers, without passwords. IPs come from Rails `request.remote_ip`;
configure `config.action_dispatch.trusted_proxies` correctly and prevent direct
access that bypasses your trusted proxy. IPv4-mapped IPv6 addresses are treated
as IPv4; IPv6 addresses are grouped by /64. This can affect unrelated clients
sharing an IP or IPv6 subnet. All keys expire, but large volumes of distinct
IPs and identifiers can still consume memory during the configured window:
apply network/edge request limits, body-size limits and capacity monitoring too.
All script keys share a Redis hash slot. The configured endpoint must accept
the scripts without cluster redirections (for example, a single Redis primary).

The authenticator interface returns the same false result for an unknown account
and an incorrect password, so both count as failures. Authenticator errors
cancel the reservation rather than counting a failure. The limiter cannot
identify arbitrary aliases accepted by custom authenticators: ensure every
equivalent login identifier normalizes to the same value above, or enforce
canonical identifiers in the authenticator. Existing authenticators may take
different time for unknown accounts and incorrect passwords; this limiter does
not make those implementations constant-time or eliminate all enumeration
signals. Review authenticators separately.

Lockouts expire automatically; users may retry after the timeout or contact an
administrator through an independently verified support channel. Never disclose
whether an account exists. Password limiting does not change existing sessions,
signed-token login, or 2FA enrollment and verification. The existing OTP verifier
already has a separate account-based lockout; no recovery-code mechanism is
provided by this gem. Protect signed-token issuance and OTP endpoints separately
at the edge. For optional Redis integration specs, set `CASINO_TEST_REDIS_URL`
to a dedicated test instance; normal unit specs do not require a Redis server.


## License

CASino is released under the [MIT License](http://www.opensource.org/licenses/MIT). See LICENSE.txt for further details.

from dataclasses import dataclass
from datetime import timedelta
from hashlib import sha256
from typing import Protocol, cast
from uuid import UUID

from redis import Redis

from .config import Settings
from .models import AuthenticationEvent, FailureCategory

KEY_PREFIX = "sentinel:feature:auth:v1"


@dataclass(frozen=True)
class StateMetrics:
    source_attempts: int
    source_failures: int
    source_successes: int
    source_unique_accounts: int
    source_unique_failed_accounts: int
    tenant_attempts: int
    tenant_failures: int
    tenant_successes: int
    tenant_unique_failed_accounts: int
    tenant_unique_failure_sources: int
    recent_account_failures: int


class AuthenticationStateStore(Protocol):
    def aggregate(self, event: AuthenticationEvent, processing_epoch: float) -> StateMetrics: ...

    def close(self) -> None: ...


class OfflineAuthenticationStateStore:
    """Deterministic event-time adapter sharing the production processor contract.

    It deliberately has no wall-clock TTL. Ordered input is pruned by the canonical
    event-time window, making accelerated, reproducible dataset runs safe.
    """

    def __init__(self, window_seconds: int = 300) -> None:
        self._window_seconds = window_seconds
        self._events: dict[UUID, AuthenticationEvent] = {}

    @staticmethod
    def _credential_failure(event: AuthenticationEvent) -> bool:
        return (
            event.event_type == "AUTHENTICATION_FAILURE"
            and event.payload.failure_category == FailureCategory.BAD_CREDENTIALS
        )

    def aggregate(self, event: AuthenticationEvent, _processing_epoch: float) -> StateMetrics:
        self._events.setdefault(event.event_id, event)
        minimum = event.occurred_at - timedelta(seconds=self._window_seconds)
        self._events = {
            event_id: candidate
            for event_id, candidate in self._events.items()
            if candidate.occurred_at > minimum
        }
        active = [
            candidate
            for candidate in self._events.values()
            if candidate.occurred_at <= event.occurred_at
        ]
        source = [
            candidate for candidate in active
            if candidate.tenant_id == event.tenant_id
            and candidate.payload.source_ip == event.payload.source_ip
        ]
        tenant = [candidate for candidate in active if candidate.tenant_id == event.tenant_id]
        source_failures = [
            candidate for candidate in source if self._credential_failure(candidate)
        ]
        tenant_failures = [
            candidate for candidate in tenant if self._credential_failure(candidate)
        ]
        recent = (
            sum(
                self._credential_failure(candidate)
                and candidate.tenant_id == event.tenant_id
                and candidate.payload.account_correlation_key
                == event.payload.account_correlation_key
                for candidate in active
            )
            if event.event_type == "AUTHENTICATION_SUCCESS"
            else 0
        )
        return StateMetrics(
            source_attempts=len(source),
            source_failures=len(source_failures),
            source_successes=sum(
                candidate.event_type == "AUTHENTICATION_SUCCESS" for candidate in source
            ),
            source_unique_accounts=len(
                {candidate.payload.account_correlation_key for candidate in source}
            ),
            source_unique_failed_accounts=len(
                {candidate.payload.account_correlation_key for candidate in source_failures}
            ),
            tenant_attempts=len(tenant),
            tenant_failures=len(tenant_failures),
            tenant_successes=sum(
                candidate.event_type == "AUTHENTICATION_SUCCESS" for candidate in tenant
            ),
            tenant_unique_failed_accounts=len(
                {candidate.payload.account_correlation_key for candidate in tenant_failures}
            ),
            tenant_unique_failure_sources=len(
                {str(candidate.payload.source_ip) for candidate in tenant_failures}
            ),
            recent_account_failures=recent,
        )

    def close(self) -> None:
        self._events.clear()


ATOMIC_AGGREGATION_SCRIPT = r"""
local event_id = ARGV[1]
local event_score = tonumber(ARGV[2])
local retention_cutoff = tonumber(ARGV[3])
local window_min = '(' .. ARGV[4]
local window_max = ARGV[5]
local ttl = tonumber(ARGV[6])
local account_key = ARGV[7]
local source_key = ARGV[8]
local result = ARGV[9]
local credential_failure = ARGV[10] == '1'

for _, key in ipairs(KEYS) do
  redis.call('ZREMRANGEBYSCORE', key, '-inf', '(' .. retention_cutoff)
end

redis.call('ZADD', KEYS[1], event_score, event_id)
redis.call('ZADD', KEYS[4], event_score, account_key .. ':' .. event_id)
redis.call('ZADD', KEYS[6], event_score, event_id)

if result == 'SUCCESS' then
  redis.call('ZADD', KEYS[3], event_score, event_id)
  redis.call('ZADD', KEYS[8], event_score, event_id)
elseif credential_failure then
  redis.call('ZADD', KEYS[2], event_score, event_id)
  redis.call('ZADD', KEYS[5], event_score, account_key .. ':' .. event_id)
  redis.call('ZADD', KEYS[7], event_score, event_id)
  redis.call('ZADD', KEYS[9], event_score, account_key .. ':' .. event_id)
  redis.call('ZADD', KEYS[10], event_score, source_key .. ':' .. event_id)
  redis.call('ZADD', KEYS[11], event_score, event_id)
end

for _, key in ipairs(KEYS) do
  redis.call('EXPIRE', key, ttl)
end

local function distinct_count(key)
  local values = redis.call('ZRANGEBYSCORE', key, window_min, window_max)
  local distinct = {}
  local count = 0
  for _, value in ipairs(values) do
    local identity = string.sub(value, 1, 64)
    if not distinct[identity] then
      distinct[identity] = true
      count = count + 1
    end
  end
  return count
end

local account_failure_count = 0
if result == 'SUCCESS' then
  account_failure_count = redis.call('ZCOUNT', KEYS[11], window_min, window_max)
end

return {
  redis.call('ZCOUNT', KEYS[1], window_min, window_max),
  redis.call('ZCOUNT', KEYS[2], window_min, window_max),
  redis.call('ZCOUNT', KEYS[3], window_min, window_max),
  distinct_count(KEYS[4]),
  distinct_count(KEYS[5]),
  redis.call('ZCOUNT', KEYS[6], window_min, window_max),
  redis.call('ZCOUNT', KEYS[7], window_min, window_max),
  redis.call('ZCOUNT', KEYS[8], window_min, window_max),
  distinct_count(KEYS[9]),
  distinct_count(KEYS[10]),
  account_failure_count
}
"""


class RedisAuthenticationStateStore:
    def __init__(self, settings: Settings, client: Redis | None = None) -> None:
        self._settings = settings
        self._client = client or Redis(
            host=settings.redis_host,
            port=settings.redis_port,
            password=settings.redis_password,
            db=settings.redis_database,
            socket_connect_timeout=settings.health_check_timeout_seconds,
            socket_timeout=settings.health_check_timeout_seconds,
            decode_responses=True,
        )

    @staticmethod
    def source_key(source_ip: str) -> str:
        return sha256(source_ip.encode("ascii")).hexdigest()

    def _keys(self, event: AuthenticationEvent) -> list[str]:
        tenant = str(event.tenant_id)
        source = self.source_key(str(event.payload.source_ip))
        account = event.payload.account_correlation_key
        source_prefix = f"{KEY_PREFIX}:source:{tenant}:{source}"
        tenant_prefix = f"{KEY_PREFIX}:tenant:{tenant}"
        account_prefix = f"{KEY_PREFIX}:account:{tenant}:{account}"
        return [
            f"{source_prefix}:attempts",
            f"{source_prefix}:failures",
            f"{source_prefix}:successes",
            f"{source_prefix}:accounts",
            f"{source_prefix}:failed-accounts",
            f"{tenant_prefix}:attempts",
            f"{tenant_prefix}:failures",
            f"{tenant_prefix}:successes",
            f"{tenant_prefix}:failed-accounts",
            f"{tenant_prefix}:failure-sources",
            f"{account_prefix}:failures",
        ]

    def aggregate(self, event: AuthenticationEvent, processing_epoch: float) -> StateMetrics:
        event_epoch = event.occurred_at.timestamp()
        retention_cutoff = processing_epoch - (
            self._settings.feature_window_seconds
            + self._settings.feature_allowed_lateness_seconds
        )
        window_min = event_epoch - self._settings.feature_window_seconds
        source_key = self.source_key(str(event.payload.source_ip))
        credential_failure = (
            event.event_type == "AUTHENTICATION_FAILURE"
            and event.payload.failure_category == FailureCategory.BAD_CREDENTIALS
        )
        raw = cast(
            list[object],
            self._client.eval(
                ATOMIC_AGGREGATION_SCRIPT,
                11,
                *self._keys(event),
                str(event.event_id),
                str(event_epoch),
                str(retention_cutoff),
                str(window_min),
                str(event_epoch),
                str(self._settings.feature_state_ttl_seconds),
                event.payload.account_correlation_key,
                source_key,
                event.payload.authentication_result.value,
                "1" if credential_failure else "0",
            ),
        )
        values = [int(cast(int | str | bytes, value)) for value in raw]
        return StateMetrics(*values)

    def close(self) -> None:
        self._client.close()

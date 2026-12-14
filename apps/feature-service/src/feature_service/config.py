from functools import lru_cache

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(case_sensitive=True)
    kafka_bootstrap_servers: str = Field(alias="KAFKA_BOOTSTRAP_SERVERS")
    kafka_client_id: str = Field(alias="KAFKA_CLIENT_ID")
    kafka_consumer_group: str = Field(alias="KAFKA_CONSUMER_GROUP")
    kafka_input_topic: str = Field(
        default="sentinel.app.security", alias="SENTINEL_FEATURE_INPUT_TOPIC"
    )
    kafka_output_topic: str = Field(
        default="sentinel.features.entity", alias="SENTINEL_FEATURE_OUTPUT_TOPIC"
    )
    redis_host: str = Field(alias="REDIS_HOST")
    redis_port: int = Field(alias="REDIS_PORT")
    redis_password: str = Field(alias="REDIS_PASSWORD")
    redis_database: int = Field(alias="REDIS_DATABASE")
    health_check_timeout_seconds: float = Field(
        default=2.0, alias="HEALTH_CHECK_TIMEOUT_SECONDS", gt=0
    )
    feature_window_seconds: int = Field(
        default=300, alias="SENTINEL_FEATURE_WINDOW_SECONDS", gt=0
    )
    feature_allowed_lateness_seconds: int = Field(
        default=60, alias="SENTINEL_FEATURE_ALLOWED_LATENESS_SECONDS", ge=0
    )
    feature_future_skew_seconds: int = Field(
        default=30, alias="SENTINEL_FEATURE_FUTURE_SKEW_SECONDS", ge=0
    )
    feature_state_ttl_seconds: int = Field(
        default=900, alias="SENTINEL_FEATURE_STATE_TTL_SECONDS", gt=0
    )
    feature_consumer_enabled: bool = Field(
        default=True, alias="SENTINEL_FEATURE_CONSUMER_ENABLED"
    )
    kafka_poll_timeout_seconds: float = Field(default=1.0, gt=0)
    kafka_retry_backoff_seconds: float = Field(default=1.0, gt=0)
    kafka_consumer_stale_after_seconds: float = Field(
        default=10.0, alias="KAFKA_CONSUMER_STALE_AFTER_SECONDS", gt=0
    )

    @model_validator(mode="after")
    def validate_state_ttl(self) -> "Settings":
        minimum_ttl = self.feature_window_seconds + self.feature_allowed_lateness_seconds
        if self.feature_state_ttl_seconds <= minimum_ttl:
            raise ValueError("feature state TTL must exceed window plus allowed lateness")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()

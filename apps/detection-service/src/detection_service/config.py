from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(case_sensitive=True)
    kafka_bootstrap_servers: str = Field(alias="KAFKA_BOOTSTRAP_SERVERS")
    kafka_client_id: str = Field(alias="KAFKA_CLIENT_ID")
    kafka_consumer_group: str = Field(
        default="sentinel-detection-service-v1", alias="KAFKA_CONSUMER_GROUP"
    )
    kafka_input_topic: str = Field(
        default="sentinel.features.entity", alias="SENTINEL_DETECTION_INPUT_TOPIC"
    )
    kafka_output_topic: str = Field(
        default="sentinel.detections", alias="SENTINEL_DETECTION_OUTPUT_TOPIC"
    )
    detection_consumer_enabled: bool = Field(
        default=True, alias="SENTINEL_DETECTION_CONSUMER_ENABLED"
    )
    kafka_poll_timeout_seconds: float = Field(default=1.0, gt=0)
    kafka_retry_backoff_seconds: float = Field(default=1.0, gt=0)
    kafka_consumer_stale_after_seconds: float = Field(
        default=10.0, alias="KAFKA_CONSUMER_STALE_AFTER_SECONDS", gt=0
    )
    health_check_timeout_seconds: float = Field(
        default=2.0, alias="HEALTH_CHECK_TIMEOUT_SECONDS", gt=0
    )
    concentrated_min_attempts: int = Field(
        default=12, alias="CREDENTIAL_STUFFING_CONCENTRATED_MIN_ATTEMPTS", ge=0
    )
    concentrated_min_failed_accounts: int = Field(
        default=8,
        alias="CREDENTIAL_STUFFING_CONCENTRATED_MIN_FAILED_ACCOUNTS",
        ge=0,
    )
    concentrated_min_failure_rate: float = Field(
        default=0.80,
        alias="CREDENTIAL_STUFFING_CONCENTRATED_MIN_FAILURE_RATE",
        ge=0,
        le=1,
    )
    concentrated_min_velocity: float = Field(
        default=2.0,
        alias="CREDENTIAL_STUFFING_CONCENTRATED_MIN_VELOCITY",
        ge=0,
    )
    distributed_min_attempts: int = Field(
        default=30, alias="CREDENTIAL_STUFFING_DISTRIBUTED_MIN_ATTEMPTS", ge=0
    )
    distributed_min_failures: int = Field(
        default=20, alias="CREDENTIAL_STUFFING_DISTRIBUTED_MIN_FAILURES", ge=0
    )
    distributed_min_failed_accounts: int = Field(
        default=15,
        alias="CREDENTIAL_STUFFING_DISTRIBUTED_MIN_FAILED_ACCOUNTS",
        ge=0,
    )
    distributed_min_failure_sources: int = Field(
        default=5,
        alias="CREDENTIAL_STUFFING_DISTRIBUTED_MIN_FAILURE_SOURCES",
        ge=0,
    )
    distributed_min_failure_rate: float = Field(
        default=0.75,
        alias="CREDENTIAL_STUFFING_DISTRIBUTED_MIN_FAILURE_RATE",
        ge=0,
        le=1,
    )
    success_min_recent_failures: int = Field(
        default=1,
        alias="CREDENTIAL_STUFFING_SUCCESS_MIN_RECENT_FAILURES",
        ge=1,
    )
    success_min_source_failed_accounts: int = Field(
        default=6,
        alias="CREDENTIAL_STUFFING_SUCCESS_MIN_SOURCE_FAILED_ACCOUNTS",
        ge=0,
    )
    success_min_source_failure_rate: float = Field(
        default=0.70,
        alias="CREDENTIAL_STUFFING_SUCCESS_MIN_SOURCE_FAILURE_RATE",
        ge=0,
        le=1,
    )
    success_min_tenant_failed_accounts: int = Field(
        default=10,
        alias="CREDENTIAL_STUFFING_SUCCESS_MIN_TENANT_FAILED_ACCOUNTS",
        ge=0,
    )
    success_min_tenant_failure_rate: float = Field(
        default=0.70,
        alias="CREDENTIAL_STUFFING_SUCCESS_MIN_TENANT_FAILURE_RATE",
        ge=0,
        le=1,
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()

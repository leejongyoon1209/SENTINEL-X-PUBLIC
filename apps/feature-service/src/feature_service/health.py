import logging

from confluent_kafka import KafkaException
from confluent_kafka.admin import AdminClient
from redis import Redis
from redis.exceptions import RedisError

from .config import Settings

logger = logging.getLogger(__name__)


def check_kafka(settings: Settings) -> str:
    try:
        client = AdminClient(
            {
                "bootstrap.servers": settings.kafka_bootstrap_servers,
                "client.id": settings.kafka_client_id,
            }
        )
        client.list_topics(timeout=settings.health_check_timeout_seconds)
        return "UP"
    except KafkaException as exc:
        logger.warning("Kafka readiness check failed (%s)", type(exc).__name__)
        return "DOWN"


def check_redis(settings: Settings) -> str:
    try:
        client = Redis(
            host=settings.redis_host,
            port=settings.redis_port,
            password=settings.redis_password,
            db=settings.redis_database,
            socket_connect_timeout=settings.health_check_timeout_seconds,
            socket_timeout=settings.health_check_timeout_seconds,
        )
        return "UP" if client.ping() else "DOWN"
    except RedisError as exc:
        logger.warning("Redis readiness check failed (%s)", type(exc).__name__)
        return "DOWN"

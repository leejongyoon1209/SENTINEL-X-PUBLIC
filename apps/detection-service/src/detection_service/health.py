import logging

from confluent_kafka import KafkaException
from confluent_kafka.admin import AdminClient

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

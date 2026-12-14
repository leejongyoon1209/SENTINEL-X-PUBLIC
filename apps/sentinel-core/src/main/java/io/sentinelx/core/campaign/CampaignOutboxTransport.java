package io.sentinelx.core.campaign;

public interface CampaignOutboxTransport {
    void publish(CampaignOutboxEvent event);
}

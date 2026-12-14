package io.sentinelx.core.console;

public class CampaignNotFoundException extends RuntimeException {
    public CampaignNotFoundException() {
        super("security campaign was not found");
    }
}

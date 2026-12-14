package io.sentinelx.core.response;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.springframework.stereotype.Component;

@Component
public class ResponsePolicy {
    private final ResponseProperties properties;
    private final Set<String> protectedSources;

    public ResponsePolicy(ResponseProperties properties) {
        this.properties = properties;
        this.protectedSources = new HashSet<>(properties.protectedSources());
    }

    public ResponseDecision decide(CampaignSnapshot campaign, Instant decidedAt) {
        var reasons = new ArrayList<ResponseReason>();
        ResponseAction requested;
        if (!"CREDENTIAL_STUFFING".equals(campaign.attackFamily())) {
            requested = ResponseAction.ALERT_ONLY;
            reasons.add(ResponseReason.UNSUPPORTED_ATTACK_FAMILY);
        } else if ("CLOSED".equals(campaign.campaignStatus())) {
            requested = ResponseAction.ALERT_ONLY;
            reasons.add(ResponseReason.CAMPAIGN_CLOSED);
        } else {
            requested = riskAction(campaign.riskScore(), reasons);
            if ("POSSIBLE_ACCOUNT_COMPROMISE".equals(campaign.attackStage())) {
                reasons.add(ResponseReason.POSSIBLE_ACCOUNT_COMPROMISE);
                requested = ResponseAction.STRICT_RATE_LIMIT;
            }
        }
        List<String> validTargets = campaign.sourceIps().stream().sorted().distinct().toList();
        List<String> safeTargets = validTargets.stream().filter(ip -> !protectedSources.contains(ip)).toList();
        if (requested != ResponseAction.ALERT_ONLY) {
            if (validTargets.size() > properties.maxTargets()) {
                requested = ResponseAction.ALERT_ONLY;
                reasons.add(ResponseReason.TARGET_FANOUT_LIMIT_EXCEEDED);
                safeTargets = List.of();
            } else if (safeTargets.isEmpty()) {
                requested = ResponseAction.ALERT_ONLY;
                reasons.add(ResponseReason.NO_SAFE_RESPONSE_TARGET);
            }
        } else {
            safeTargets = List.of();
        }
        reasons = reasons.stream().distinct().sorted(Comparator.comparing(Enum::ordinal))
                .collect(java.util.stream.Collectors.toCollection(ArrayList::new));
        return new ResponseDecision(campaign.eventId(), campaign.campaignId(), campaign.revision(),
                campaign.tenantId(), campaign.riskScore(), campaign.severity(), campaign.attackStage(),
                requested, reasons, safeTargets, decidedAt);
    }

    private static ResponseAction riskAction(int risk, List<ResponseReason> reasons) {
        if (risk >= 75) { reasons.add(ResponseReason.CRITICAL_RISK); return ResponseAction.STRICT_RATE_LIMIT; }
        if (risk >= 50) { reasons.add(ResponseReason.HIGH_RISK_CREDENTIAL_ATTACK); return ResponseAction.TEMPORARY_RATE_LIMIT; }
        reasons.add(ResponseReason.MEDIUM_RISK_ALERT_ONLY);
        return ResponseAction.ALERT_ONLY;
    }
}

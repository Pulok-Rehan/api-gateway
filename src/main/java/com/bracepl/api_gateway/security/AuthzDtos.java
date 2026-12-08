package com.bracepl.api_gateway.security;

import java.util.List;
import java.util.Set;

public final class AuthzDtos {

    private AuthzDtos() {}

    public record GatewayAuthorizeRequest(
            String userId,
            String investorCode,
            String userType,
            List<String> roles,
            String tokenId,
            Long tokenVersion,
            String serviceCode,
            String httpMethod,
            String requestPath,
            String clientIp,
            String correlationId
    ) {}

    public record GatewayAuthorizeResponse(
            boolean allowed,
            boolean publicEndpoint,
            String decisionReason,
            String matchedEndpointId,
            String matchedServiceCode,
            String matchedPattern,
            Set<String> requiredPermissions,
            long cacheTtlSeconds
    ) {}
}

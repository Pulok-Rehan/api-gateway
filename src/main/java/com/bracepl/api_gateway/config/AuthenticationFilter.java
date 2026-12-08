package com.bracepl.api_gateway.config;

import org.springframework.cloud.gateway.filter.GatewayFilter;
import org.springframework.cloud.gateway.filter.factory.AbstractGatewayFilterFactory;
import org.springframework.stereotype.Component;

/**
 * Retained for backward compatibility with existing route YAML configurations.
 * Centralized authentication, anti-spoofing header sanitization, and DB-backed
 * dynamic RBAC authorization are enforced uniformly across ALL routes by
 * {@link com.bracepl.api_gateway.security.GatewayAuthorizationGlobalFilter}.
 */
@Component
public class AuthenticationFilter extends AbstractGatewayFilterFactory<AuthenticationFilter.Config> {

    public AuthenticationFilter() {
        super(Config.class);
    }

    public static class Config {}

    @Override
    public GatewayFilter apply(Config config) {
        return (exchange, chain) -> chain.filter(exchange);
    }
}

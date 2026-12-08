package com.bracepl.api_gateway.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;

@Getter
@Setter
@ConfigurationProperties(prefix = "app.auth")
public class GatewayAuthProperties {
    private String authServiceUrl = "http://localhost:9090";
    private String jwksUri = "http://localhost:9090/.well-known/jwks.json";
    private String internalServiceKey = "change-this-internal-gateway-secret-min-32-chars";
    private String gatewaySigningSecret = "change-this-gateway-hmac-secret-min-32-chars";
    private String jwtIssuer = "https://auth.bracepl.internal";
    private String jwtAudience = "bracepl-microservices";
    private String fallbackPublicKey;
    private int connectTimeoutMs = 2000;
    private int responseTimeoutMs = 3000;
    private long jwksRefreshSeconds = 300;
    private long decisionCacheTtlSeconds = 30;
    private boolean failClosed = true;
    private boolean redisEnabled = true;
    private String cacheInvalidationChannel = "auth:cache-invalidation";
    private List<String> bootstrapPublicPaths = List.of(
            "/auth/auth/login",
            "/auth/auth/register",
            "/auth/auth/refresh",
            "/auth/.well-known/jwks.json",
            "/actuator/health"
    );
}


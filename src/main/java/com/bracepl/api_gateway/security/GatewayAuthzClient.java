package com.bracepl.api_gateway.security;

import com.bracepl.api_gateway.config.GatewayAuthProperties;
import com.bracepl.api_gateway.security.AuthzDtos.GatewayAuthorizeRequest;
import com.bracepl.api_gateway.security.AuthzDtos.GatewayAuthorizeResponse;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.cloud.client.circuitbreaker.ReactiveCircuitBreaker;
import org.springframework.cloud.client.circuitbreaker.ReactiveCircuitBreakerFactory;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Slf4j
@Service
public class GatewayAuthzClient {

    public static final String INTERNAL_KEY_HEADER = "X-Internal-Service-Key";
    private static final String REVOKED_JTI_PREFIX = "auth:revoked-jti:";
    private static final String POLICY_VERSION_KEY = "auth:policy-version";
    private static final String GW_DECISION_PREFIX = "gw:authz:";

    private final WebClient authServiceWebClient;
    private final GatewayAuthProperties props;
    private final ReactiveStringRedisTemplate redisTemplate;
    private final ReactiveCircuitBreaker circuitBreaker;
    private final ObjectMapper objectMapper;

    // Fast L1 in-memory decision cache cleared immediately on Redis Pub/Sub invalidation events
    private final Map<String, LocalDecision> localDecisionCache = new ConcurrentHashMap<>();

    public GatewayAuthzClient(
            WebClient authServiceWebClient,
            GatewayAuthProperties props,
            ObjectProvider<ReactiveStringRedisTemplate> redisTemplateProvider,
            ObjectProvider<ReactiveCircuitBreakerFactory<?, ?>> cbFactoryProvider,
            ObjectMapper objectMapper) {
        this.authServiceWebClient = authServiceWebClient;
        this.props = props;
        this.redisTemplate = redisTemplateProvider.getIfAvailable();
        ReactiveCircuitBreakerFactory<?, ?> factory = cbFactoryProvider.getIfAvailable();
        this.circuitBreaker = factory != null ? factory.create("authServiceAuthz") : null;
        this.objectMapper = objectMapper;
    }

    public void clearLocalCaches() {
        localDecisionCache.clear();
        log.debug("Cleared gateway local authorization decision cache");
    }

    public Mono<Boolean> isTokenRevoked(String jti) {
        if (jti == null || jti.isBlank() || !useRedis()) {
            return Mono.just(false);
        }
        return redisTemplate.hasKey(REVOKED_JTI_PREFIX + jti)
                .timeout(Duration.ofMillis(500))
                .onErrorResume(err -> {
                    log.warn("Redis revocation check error (delegating to auth-service): {}", err.getMessage());
                    return Mono.just(false);
                });
    }

    public Mono<GatewayAuthorizeResponse> authorize(GatewayAuthorizeRequest request) {
        return resolvePolicyVersion()
                .flatMap(policyVersion -> {
                    String cacheKey = buildDecisionKey(policyVersion, request);
                    LocalDecision l1 = localDecisionCache.get(cacheKey);
                    if (l1 != null && l1.expiresAt().isAfter(Instant.now())) {
                        return Mono.just(l1.response());
                    }
                    return readRedisDecision(cacheKey)
                            .switchIfEmpty(Mono.defer(() -> callAuthService(request)
                                    .flatMap(resp -> cacheIfAllowed(cacheKey, resp).thenReturn(resp))));
                });
    }

    private Mono<GatewayAuthorizeResponse> callAuthService(GatewayAuthorizeRequest request) {
        Mono<GatewayAuthorizeResponse> remoteCall = authServiceWebClient.post()
                .uri("/internal/authz/authorize")
                .header(INTERNAL_KEY_HEADER, props.getInternalServiceKey())
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(request)
                .retrieve()
                .bodyToMono(GatewayAuthorizeResponse.class)
                .timeout(Duration.ofMillis(props.getResponseTimeoutMs()));

        if (circuitBreaker != null) {
            return circuitBreaker.run(remoteCall, this::handleAuthServiceFailure);
        }
        return remoteCall.onErrorResume(this::handleAuthServiceFailure);
    }

    /**
     * FAIL-CLOSED: If Auth Service is unavailable, timed out, or circuit is open,
     * protected requests MUST be denied (503 Service Unavailable).
     */
    private Mono<GatewayAuthorizeResponse> handleAuthServiceFailure(Throwable throwable) {
        log.error("Authorization service unavailable (fail-closed): {}", throwable.getMessage());
        return Mono.error(new GatewayAuthException(
                503,
                "AUTH_SERVICE_UNAVAILABLE",
                "Authorization service is currently unavailable"
        ));
    }

    private Mono<String> resolvePolicyVersion() {
        if (!useRedis()) {
            return Mono.just("local");
        }
        return redisTemplate.opsForValue().get(POLICY_VERSION_KEY)
                .timeout(Duration.ofMillis(500))
                .defaultIfEmpty("1")
                .onErrorReturn("fallback");
    }

    private Mono<GatewayAuthorizeResponse> readRedisDecision(String cacheKey) {
        if (!useRedis()) {
            return Mono.empty();
        }
        return redisTemplate.opsForValue().get(GW_DECISION_PREFIX + cacheKey)
                .timeout(Duration.ofMillis(500))
                .flatMap(json -> {
                    try {
                        GatewayAuthorizeResponse resp = objectMapper.readValue(json, GatewayAuthorizeResponse.class);
                        long ttl = Math.min(resp.cacheTtlSeconds(), props.getDecisionCacheTtlSeconds());
                        if (ttl > 0) {
                            localDecisionCache.put(cacheKey, new LocalDecision(resp, Instant.now().plusSeconds(ttl)));
                        }
                        return Mono.just(resp);
                    } catch (Exception e) {
                        return Mono.empty();
                    }
                })
                .onErrorResume(err -> Mono.empty());
    }

    private Mono<Void> cacheIfAllowed(String cacheKey, GatewayAuthorizeResponse resp) {
        long ttl = Math.min(resp.cacheTtlSeconds(), props.getDecisionCacheTtlSeconds());
        if (!resp.allowed() || ttl <= 0) {
            return Mono.empty();
        }
        localDecisionCache.put(cacheKey, new LocalDecision(resp, Instant.now().plusSeconds(ttl)));
        if (!useRedis()) {
            return Mono.empty();
        }
        try {
            String json = objectMapper.writeValueAsString(resp);
            return redisTemplate.opsForValue()
                    .set(GW_DECISION_PREFIX + cacheKey, json, Duration.ofSeconds(ttl))
                    .timeout(Duration.ofMillis(500))
                    .onErrorResume(err -> Mono.just(false))
                    .then();
        } catch (Exception e) {
            return Mono.empty();
        }
    }

    private boolean useRedis() {
        return props.isRedisEnabled() && redisTemplate != null;
    }

    private String buildDecisionKey(String policyVersion, GatewayAuthorizeRequest req) {
        String roles = req.roles() == null ? "" : String.join(",", req.roles());
        String raw = policyVersion + "|" + req.userId() + "|" + req.tokenVersion()
                + "|" + roles + "|" + req.serviceCode() + "|" + req.httpMethod() + "|" + req.requestPath();
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(raw.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(hash.length * 2);
            for (byte b : hash) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            return raw;
        }
    }

    private record LocalDecision(GatewayAuthorizeResponse response, Instant expiresAt) {}
}


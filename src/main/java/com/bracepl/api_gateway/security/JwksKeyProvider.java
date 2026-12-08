package com.bracepl.api_gateway.security;

import com.bracepl.api_gateway.config.GatewayAuthProperties;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReference;

@Slf4j
@Component
public class JwksKeyProvider {

    private final WebClient authServiceWebClient;
    private final GatewayAuthProperties props;
    private final ObjectMapper objectMapper;

    @Value("${app.jwt.public-key:}")
    private String legacyPublicKey;

    private final Map<String, RSAPublicKey> keysByKid = new ConcurrentHashMap<>();
    private final AtomicReference<RSAPublicKey> fallbackKey = new AtomicReference<>();
    private final AtomicReference<Instant> lastRefresh = new AtomicReference<>(Instant.EPOCH);

    public JwksKeyProvider(WebClient authServiceWebClient, GatewayAuthProperties props, ObjectMapper objectMapper) {
        this.authServiceWebClient = authServiceWebClient;
        this.props = props;
        this.objectMapper = objectMapper;
    }

    @PostConstruct
    public void initFallbackKey() {
        String configured = (props.getFallbackPublicKey() != null && !props.getFallbackPublicKey().isBlank())
                ? props.getFallbackPublicKey()
                : legacyPublicKey;
        if (configured != null && !configured.isBlank()) {
            try {
                fallbackKey.set(parseX509PublicKey(configured));
                log.info("Loaded configured fallback RS256 public key");
            } catch (Exception e) {
                log.warn("Configured fallback RS256 public key could not be parsed: {}", e.getMessage());
            }
        }
    }

    public void registerKeyForTest(String kid, RSAPublicKey key) {
        keysByKid.put(kid, key);
        lastRefresh.set(Instant.now());
    }

    public Mono<RSAPublicKey> resolvePublicKey(String kid) {
        Instant now = Instant.now();
        boolean stale = Duration.between(lastRefresh.get(), now).getSeconds() >= props.getJwksRefreshSeconds();

        if (!stale && kid != null && keysByKid.containsKey(kid)) {
            return Mono.just(keysByKid.get(kid));
        }
        if (!stale && kid == null && !keysByKid.isEmpty()) {
            return Mono.just(keysByKid.values().iterator().next());
        }

        return refreshJwks()
                .then(Mono.defer(() -> {
                    RSAPublicKey resolved = pickKey(kid);
                    if (resolved != null) {
                        return Mono.just(resolved);
                    }
                    return Mono.error(new GatewayAuthException(401, "UNKNOWN_SIGNING_KEY", "Unable to resolve JWT signing key"));
                }))
                .onErrorResume(err -> {
                    RSAPublicKey cachedOrFallback = pickKey(kid);
                    if (cachedOrFallback != null) {
                        log.warn("JWKS refresh failed ({}); using cached/fallback public key", err.getMessage());
                        return Mono.just(cachedOrFallback);
                    }
                    return Mono.error(new GatewayAuthException(503, "JWKS_UNAVAILABLE", "JWT verification keys unavailable"));
                });
    }

    private RSAPublicKey pickKey(String kid) {
        if (kid != null && keysByKid.containsKey(kid)) {
            return keysByKid.get(kid);
        }
        if (keysByKid.size() == 1 && (kid == null || kid.isBlank())) {
            return keysByKid.values().iterator().next();
        }
        return fallbackKey.get();
    }

    private Mono<Void> refreshJwks() {
        return authServiceWebClient.get()
                .uri(props.getJwksUri())
                .retrieve()
                .bodyToMono(String.class)
                .timeout(Duration.ofMillis(props.getResponseTimeoutMs()))
                .doOnNext(this::parseAndStoreJwks)
                .then();
    }

    private void parseAndStoreJwks(String json) {
        try {
            JsonNode root = objectMapper.readTree(json);
            JsonNode keys = root.path("keys");
            if (!keys.isArray()) {
                return;
            }
            Map<String, RSAPublicKey> parsed = new ConcurrentHashMap<>();
            for (JsonNode keyNode : keys) {
                if (!"RSA".equals(keyNode.path("kty").asText())) {
                    continue;
                }
                String alg = keyNode.path("alg").asText("RS256");
                if (!"RS256".equals(alg)) {
                    continue;
                }
                String kid = keyNode.path("kid").asText("default");
                BigInteger n = new BigInteger(1, Base64.getUrlDecoder().decode(keyNode.path("n").asText()));
                BigInteger e = new BigInteger(1, Base64.getUrlDecoder().decode(keyNode.path("e").asText()));
                RSAPublicKey pubKey = (RSAPublicKey) KeyFactory.getInstance("RSA")
                        .generatePublic(new RSAPublicKeySpec(n, e));
                parsed.put(kid, pubKey);
            }
            if (!parsed.isEmpty()) {
                keysByKid.clear();
                keysByKid.putAll(parsed);
                lastRefresh.set(Instant.now());
                log.debug("Refreshed {} RS256 key(s) from JWKS", parsed.size());
            }
        } catch (Exception e) {
            throw new IllegalStateException("Failed parsing JWKS payload", e);
        }
    }

    private RSAPublicKey parseX509PublicKey(String raw) throws Exception {
        String clean = raw.replace("\\n", "\n")
                .replaceAll("-----BEGIN [A-Z ]+-----", "")
                .replaceAll("-----END [A-Z ]+-----", "")
                .replaceAll("\\s+", "");
        byte[] decoded = Base64.getDecoder().decode(clean);
        return (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(decoded));
    }
}


package com.bracepl.api_gateway;

import com.bracepl.api_gateway.config.GatewayAuthProperties;
import com.bracepl.api_gateway.exception.GatewayErrorWriter;
import com.bracepl.api_gateway.security.*;
import com.bracepl.api_gateway.security.AuthzDtos.GatewayAuthorizeResponse;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.jsonwebtoken.Jwts;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class GatewayAuthorizationGlobalFilterTest {

    private KeyPair rsaKeyPair;
    private GatewayAuthProperties props;
    private GatewayAuthzClient authzClient;
    private GatewayAuthorizationGlobalFilter filter;

    @BeforeEach
    void setUp() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        rsaKeyPair = gen.generateKeyPair();

        props = new GatewayAuthProperties();
        props.setJwtIssuer("https://auth.bracepl.test");
        props.setJwtAudience("bracepl-microservices");
        props.setGatewaySigningSecret("unit-test-gateway-hmac-secret-32-chars");
        props.setRedisEnabled(false);

        ObjectMapper objectMapper = new ObjectMapper();
        JwksKeyProvider keyProvider = new JwksKeyProvider(WebClient.builder().build(), props, objectMapper);
        keyProvider.registerKeyForTest("test-kid", (RSAPublicKey) rsaKeyPair.getPublic());

        JwtTokenValidator validator = new JwtTokenValidator(keyProvider, props, objectMapper);
        authzClient = mock(GatewayAuthzClient.class);
        when(authzClient.isTokenRevoked(any())).thenReturn(Mono.just(false));

        GatewayHeaderSigner signer = new GatewayHeaderSigner(props);
        GatewayErrorWriter errorWriter = new GatewayErrorWriter(objectMapper);
        filter = new GatewayAuthorizationGlobalFilter(props, validator, authzClient, signer, errorWriter);
    }

    @Test
    void validTokenStripsSpoofedHeadersAndPropagatesVerifiedClaims() {
        String jwt = signValidToken("674f1c2e8a4b2c001f9a1042", "investor01", "INV-2026-00481", List.of("ROLE_INVESTOR"));
        when(authzClient.authorize(any())).thenReturn(Mono.just(
                new GatewayAuthorizeResponse(true, false, "AUTHORIZED", "674f1c2e8a4b2c001f9a9001", "rm-trade-service",
                        "/api/v1/trades/**", Set.of("TRADE_READ"), 30)
        ));

        MockServerHttpRequest req = MockServerHttpRequest.get("/api/v1/trades/orders")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt)
                // Attacker tries to spoof admin identity headers
                .header("X-User-Id", "1")
                .header("X-User-Roles", "ROLE_SUPER_ADMIN")
                .header("X-Investor-Code", "VICTIM-999")
                .header("X-Gateway-Auth-Verified", "true")
                .build();
        MockServerWebExchange exchange = MockServerWebExchange.from(req);

        AtomicReference<ServerHttpRequest> forwarded = new AtomicReference<>();
        GatewayFilterChain chain = ex -> {
            forwarded.set(ex.getRequest());
            return Mono.empty();
        };

        StepVerifier.create(filter.filter(exchange, chain)).verifyComplete();

        ServerHttpRequest downstream = forwarded.get();
        assertThat(downstream).isNotNull();
        assertThat(downstream.getHeaders().getFirst("X-User-Id")).isEqualTo("674f1c2e8a4b2c001f9a1042");
        assertThat(downstream.getHeaders().getFirst("X-Username")).isEqualTo("investor01");
        assertThat(downstream.getHeaders().getFirst("X-Investor-Code")).isEqualTo("INV-2026-00481");
        assertThat(downstream.getHeaders().getFirst("X-User-Roles")).isEqualTo("ROLE_INVESTOR");
        assertThat(downstream.getHeaders().getFirst("X-Gateway-Auth-Verified")).isEqualTo("true");
        assertThat(downstream.getHeaders().getFirst("X-Gateway-Signature")).isNotBlank();
    }

    @Test
    void insufficientPermissionsReturns403AndDoesNotForward() {
        String jwt = signValidToken("674f1c2e8a4b2c001f9a1042", "investor01", "INV-2026-00481", List.of("ROLE_INVESTOR"));
        when(authzClient.authorize(any())).thenReturn(Mono.just(
                new GatewayAuthorizeResponse(false, false, "INSUFFICIENT_PERMISSIONS", "674f1c2e8a4b2c001f9a9002", "ekyc-service",
                        "/ekyc/approve/**", Set.of("EKYC_APPROVE"), 0)
        ));

        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post("/ekyc/approve/55")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt)
                        .build()
        );

        AtomicReference<Boolean> called = new AtomicReference<>(false);
        StepVerifier.create(filter.filter(exchange, ex -> {
            called.set(true);
            return Mono.empty();
        })).verifyComplete();

        assertThat(called.get()).isFalse();
        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
    }

    @Test
    void authServiceUnavailableFailsClosedWith503() {
        String jwt = signValidToken("674f1c2e8a4b2c001f9a1042", "investor01", "INV-2026-00481", List.of("ROLE_INVESTOR"));
        when(authzClient.authorize(any())).thenReturn(Mono.error(
                new GatewayAuthException(503, "AUTH_SERVICE_UNAVAILABLE", "Auth service down")
        ));

        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/trades/orders")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt)
                        .build()
        );

        AtomicReference<Boolean> called = new AtomicReference<>(false);
        StepVerifier.create(filter.filter(exchange, ex -> {
            called.set(true);
            return Mono.empty();
        })).verifyComplete();

        assertThat(called.get()).isFalse();
        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
    }

    @Test
    void externalCallToInternalEndpointIsBlockedWith403() {
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post("/internal/authz/authorize").build()
        );

        StepVerifier.create(filter.filter(exchange, ex -> Mono.empty())).verifyComplete();
        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
    }

    @Test
    void algConfusionJwtIsRejectedWith401() {
        String hs256Header = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"HS256\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        String payload = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"userId\":1,\"roles\":[\"ROLE_SUPER_ADMIN\"]}".getBytes(StandardCharsets.UTF_8));
        String forged = hs256Header + "." + payload + ".fakesig";

        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/trades/orders")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + forged)
                        .build()
        );

        StepVerifier.create(filter.filter(exchange, ex -> Mono.empty())).verifyComplete();
        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void bootstrapPublicLoginPathPassesThroughWithSpoofedHeadersStripped() {
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post("/auth/login")
                        .header("X-User-Id", "999")
                        .header("X-User-Roles", "ROLE_SUPER_ADMIN")
                        .build()
        );

        AtomicReference<ServerHttpRequest> forwarded = new AtomicReference<>();
        StepVerifier.create(filter.filter(exchange, ex -> {
            forwarded.set(ex.getRequest());
            return Mono.empty();
        })).verifyComplete();

        assertThat(forwarded.get()).isNotNull();
        assertThat(forwarded.get().getHeaders().getFirst("X-User-Id")).isNull();
        assertThat(forwarded.get().getHeaders().getFirst("X-User-Roles")).isNull();
    }

    private String signValidToken(String userId, String username, String investorCode, List<String> roles) {
        Instant now = Instant.now();
        return Jwts.builder()
                .header().keyId("test-kid").type("JWT").and()
                .id(UUID.randomUUID().toString())
                .issuer(props.getJwtIssuer())
                .subject("pub-" + userId)
                .audience().add(props.getJwtAudience()).and()
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(300)))
                .claim("userId", userId)
                .claim("username", username)
                .claim("email", username + "@bracepl.test")
                .claim("investorCode", investorCode)
                .claim("userType", "INVESTOR")
                .claim("roles", roles)
                .claim("tokenVersion", 1L)
                .signWith((RSAPrivateKey) rsaKeyPair.getPrivate(), Jwts.SIG.RS256)
                .compact();
    }
}


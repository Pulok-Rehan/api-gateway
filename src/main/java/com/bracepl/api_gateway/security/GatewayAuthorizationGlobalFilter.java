package com.bracepl.api_gateway.security;

import com.bracepl.api_gateway.config.GatewayAuthProperties;
import com.bracepl.api_gateway.exception.GatewayErrorWriter;
import com.bracepl.api_gateway.security.AuthzDtos.GatewayAuthorizeRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.cloud.gateway.route.Route;
import org.springframework.cloud.gateway.support.ServerWebExchangeUtils;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;

@Slf4j
@Component
@RequiredArgsConstructor
public class GatewayAuthorizationGlobalFilter implements GlobalFilter, Ordered {

    public static final Set<String> TRUSTED_IDENTITY_HEADERS = Set.of(
            "X-User-Id",
            "X-User-Public-Id",
            "X-Username",
            "X-User-Email",
            "X-Investor-Code",
            "X-User-Type",
            "X-User-Roles",
            "X-Auth-Token-Id",
            "X-Gateway-Auth-Verified",
            "X-Gateway-Timestamp",
            "X-Gateway-Signature",
            "X-Internal-Service-Key"
    );

    private final GatewayAuthProperties props;
    private final JwtTokenValidator jwtTokenValidator;
    private final GatewayAuthzClient authzClient;
    private final GatewayHeaderSigner headerSigner;
    private final GatewayErrorWriter errorWriter;

    @Override
    public int getOrder() {
        // Run after RouteToRequestUrlFilter so GATEWAY_ROUTE_ATTR is populated, before NettyRoutingFilter
        return -50;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        ServerHttpRequest request = exchange.getRequest();

        // Allow CORS preflight OPTIONS without auth
        if (HttpMethod.OPTIONS.equals(request.getMethod())) {
            return chain.filter(exchange);
        }

        String correlationId = resolveCorrelationId(request);
        String rawPath = request.getURI().getPath();
        String httpMethod = request.getMethod() != null ? request.getMethod().name() : "GET";

        // 1. Always strip spoofable client-supplied internal identity headers
        ServerHttpRequest sanitizedRequest = stripUntrustedHeaders(request, correlationId);
        ServerWebExchange sanitizedExchange = exchange.mutate().request(sanitizedRequest).build();
        sanitizedExchange.getResponse().getHeaders().set("X-Correlation-Id", correlationId);

        // 2. Never allow external callers to reach internal endpoints through the gateway
        if (rawPath.startsWith("/internal/") || rawPath.equals("/internal")) {
            return errorWriter.writeError(sanitizedExchange, 403, "FORBIDDEN_INTERNAL_PATH",
                    "Internal endpoints are not publicly accessible", correlationId);
        }

        // 3. Bootstrap public auth endpoints (login/register/refresh/jwks/health)
        if (isBootstrapPublicPath(rawPath)) {
            return chain.filter(sanitizedExchange);
        }

        Route route = sanitizedExchange.getAttribute(ServerWebExchangeUtils.GATEWAY_ROUTE_ATTR);
        String serviceCode = route != null ? route.getId() : "*";
        String clientIp = extractClientIp(sanitizedRequest);

        String authHeader = sanitizedRequest.getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
        boolean hasBearer = authHeader != null && authHeader.startsWith("Bearer ");

        // 4. Unauthenticated request: check if endpoint is registered as public in DB/Redis
        if (!hasBearer) {
            GatewayAuthorizeRequest publicCheck = new GatewayAuthorizeRequest(
                    null, null, null, List.of(), null, null,
                    serviceCode, httpMethod, rawPath, clientIp, correlationId
            );
            return authzClient.authorize(publicCheck)
                    .flatMap(decision -> {
                        if (decision.allowed() && decision.publicEndpoint()) {
                            return chain.filter(sanitizedExchange);
                        }
                        return errorWriter.writeError(sanitizedExchange, 401, "UNAUTHORIZED",
                                "Missing or invalid Authorization Bearer token", correlationId);
                    })
                    .onErrorResume(GatewayAuthException.class, ex ->
                            errorWriter.writeError(sanitizedExchange, ex.getHttpStatus(), ex.getCode(), ex.getMessage(), correlationId));
        }

        // 5. Authenticated request:
        //    (a) Validate RS256 JWT locally at the gateway (JWKS / public key)
        //    (b) Check Redis JTI revocation
        //    (c) Check dynamic DB-backed endpoint authorization via Auth Service / Redis cache (fail-closed)
        //    (d) Inject verified, signed identity headers and forward downstream
        String token = authHeader.substring(7).trim();
        return jwtTokenValidator.validate(token)
                .flatMap(user -> authzClient.isTokenRevoked(user.tokenId())
                        .flatMap(revoked -> {
                            if (Boolean.TRUE.equals(revoked)) {
                                return Mono.error(new GatewayAuthException(401, "TOKEN_REVOKED", "Access token has been revoked"));
                            }
                            GatewayAuthorizeRequest authzReq = new GatewayAuthorizeRequest(
                                    user.userId(),
                                    user.investorCode(),
                                    user.userType(),
                                    user.roles(),
                                    user.tokenId(),
                                    user.tokenVersion(),
                                    serviceCode,
                                    httpMethod,
                                    rawPath,
                                    clientIp,
                                    correlationId
                            );
                            return authzClient.authorize(authzReq)
                                    .flatMap(decision -> {
                                        if (!decision.allowed()) {
                                            boolean tokenInvalid = "TOKEN_REVOKED".equals(decision.decisionReason())
                                                    || "TOKEN_VERSION_STALE".equals(decision.decisionReason())
                                                    || "AUTHENTICATION_REQUIRED".equals(decision.decisionReason());
                                            int status = tokenInvalid ? 401 : 403;
                                            return errorWriter.writeError(
                                                    sanitizedExchange,
                                                    status,
                                                    decision.decisionReason(),
                                                    tokenInvalid ? "Token is no longer valid" : "Access denied for this API endpoint",
                                                    correlationId
                                            );
                                        }
                                        ServerHttpRequest enrichedRequest = injectTrustedHeaders(sanitizedRequest, user, correlationId);
                                        return chain.filter(sanitizedExchange.mutate().request(enrichedRequest).build());
                                    });
                        }))
                .onErrorResume(GatewayAuthException.class, ex ->
                        errorWriter.writeError(sanitizedExchange, ex.getHttpStatus(), ex.getCode(), ex.getMessage(), correlationId))
                .onErrorResume(ex -> {
                    log.error("Unexpected gateway authorization error (fail-closed): {}", ex.getMessage());
                    return errorWriter.writeError(sanitizedExchange, 503, "AUTHZ_ERROR",
                            "Authorization verification failed", correlationId);
                });
    }

    private ServerHttpRequest stripUntrustedHeaders(ServerHttpRequest request, String correlationId) {
        return request.mutate()
                .headers(headers -> {
                    for (String h : TRUSTED_IDENTITY_HEADERS) {
                        headers.remove(h);
                    }
                    headers.set("X-Correlation-Id", correlationId);
                })
                .build();
    }

    private ServerHttpRequest injectTrustedHeaders(
            ServerHttpRequest sanitizedRequest, AuthenticatedUser user, String correlationId) {
        String userId = user.userId() != null ? user.userId() : "";
        String rolesCsv = user.roles() == null ? "" : String.join(",", user.roles());
        String investorCode = user.investorCode() != null ? user.investorCode() : "";
        long epochSeconds = Instant.now().getEpochSecond();
        String signature = headerSigner.sign(userId, investorCode, rolesCsv, epochSeconds);

        return sanitizedRequest.mutate()
                .headers(h -> {
                    h.set("X-User-Id", userId);
                    if (user.publicId() != null) h.set("X-User-Public-Id", user.publicId());
                    if (user.mobileNumber() != null) h.set("X-Username", user.mobileNumber());
                    if (user.email() != null) h.set("X-User-Email", user.email());
                    if (!investorCode.isBlank()) h.set("X-Investor-Code", investorCode);
                    if (user.userType() != null) h.set("X-User-Type", user.userType());
                    h.set("X-User-Roles", rolesCsv);
                    if (user.tokenId() != null) h.set("X-Auth-Token-Id", user.tokenId());
                    h.set("X-Gateway-Auth-Verified", "true");
                    h.set("X-Gateway-Timestamp", String.valueOf(epochSeconds));
                    if (!signature.isBlank()) h.set("X-Gateway-Signature", signature);
                    h.set("X-Correlation-Id", correlationId);
                })
                .build();
    }

    private boolean isBootstrapPublicPath(String path) {
        if (props.getBootstrapPublicPaths() == null) {
            return false;
        }
        for (String publicPath : props.getBootstrapPublicPaths()) {
            if (path.equals(publicPath) || path.startsWith(publicPath + "/")) {
                return true;
            }
        }
        return false;
    }

    private String resolveCorrelationId(ServerHttpRequest request) {
        String existing = request.getHeaders().getFirst("X-Correlation-Id");
        return (existing != null && !existing.isBlank()) ? existing : UUID.randomUUID().toString();
    }

    private String extractClientIp(ServerHttpRequest request) {
        String xff = request.getHeaders().getFirst("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) {
            return xff.split(",")[0].trim();
        }
        return request.getRemoteAddress() != null
                ? request.getRemoteAddress().getAddress().getHostAddress()
                : "unknown";
    }
}


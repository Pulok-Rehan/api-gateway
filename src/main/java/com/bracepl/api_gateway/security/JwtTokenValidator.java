package com.bracepl.api_gateway.security;

import com.bracepl.api_gateway.config.GatewayAuthProperties;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import java.util.List;
import java.util.Objects;

@Component
@RequiredArgsConstructor
public class JwtTokenValidator {

    private final JwksKeyProvider jwksKeyProvider;
    private final GatewayAuthProperties props;
    private final ObjectMapper objectMapper;

    public Mono<AuthenticatedUser> validate(String token) {
        String kid;
        try {
            kid = inspectAndEnforceRs256Header(token);
        } catch (GatewayAuthException e) {
            return Mono.error(e);
        }

        return jwksKeyProvider.resolvePublicKey(kid)
                .flatMap(pubKey -> verifySignatureAndParse(token, pubKey));
    }

    private Mono<AuthenticatedUser> verifySignatureAndParse(String token, RSAPublicKey publicKey) {
        try {
            var parserBuilder = Jwts.parser().verifyWith(publicKey);
            if (props.getJwtIssuer() != null && !props.getJwtIssuer().isBlank()) {
                parserBuilder.requireIssuer(props.getJwtIssuer());
            }
            if (props.getJwtAudience() != null && !props.getJwtAudience().isBlank()) {
                parserBuilder.requireAudience(props.getJwtAudience());
            }

            Jws<Claims> jws = parserBuilder.build().parseSignedClaims(token);
            if (!"RS256".equals(jws.getHeader().getAlgorithm())) {
                return Mono.error(new GatewayAuthException(401, "INVALID_TOKEN_ALG", "Only RS256 tokens are accepted"));
            }

            Claims claims = jws.getPayload();
            Object rawUserId = claims.get("userId");
            if (rawUserId == null || String.valueOf(rawUserId).isBlank()) {
                return Mono.error(new GatewayAuthException(401, "INVALID_TOKEN_CLAIMS", "Missing userId claim"));
            }
            String userId = String.valueOf(rawUserId);
            Number tokenVerNum = claims.get("tokenVersion", Number.class);

            @SuppressWarnings("unchecked")
            List<String> rawRoles = claims.get("roles", List.class);
            List<String> roles = rawRoles == null
                    ? List.of()
                    : rawRoles.stream().filter(Objects::nonNull).map(Object::toString).toList();

            return Mono.just(new AuthenticatedUser(
                    userId,
                    claims.getSubject(),
                    claims.get("mobileNumber", String.class),
                    claims.get("email", String.class),
                    claims.get("investorCode", String.class),
                    claims.get("userType", String.class),
                    roles,
                    claims.getId(),
                    tokenVerNum != null ? tokenVerNum.longValue() : null,
                    claims.getExpiration() != null ? claims.getExpiration().toInstant() : null
            ));
        } catch (JwtException | IllegalArgumentException e) {
            return Mono.error(new GatewayAuthException(401, "INVALID_TOKEN", "Invalid or expired bearer token"));
        }
    }

    private String inspectAndEnforceRs256Header(String token) {
        if (token == null || token.isBlank()) {
            throw new GatewayAuthException(401, "MISSING_TOKEN", "Missing bearer token");
        }
        String[] parts = token.split("\\.");
        if (parts.length != 3) {
            throw new GatewayAuthException(401, "MALFORMED_TOKEN", "Malformed JWT token");
        }
        try {
            byte[] headerBytes = Base64.getUrlDecoder().decode(parts[0]);
            JsonNode header = objectMapper.readTree(headerBytes);
            String alg = header.path("alg").asText("");
            if (!"RS256".equals(alg)) {
                throw new GatewayAuthException(401, "INVALID_TOKEN_ALG", "JWT algorithm must be RS256");
            }
            String kid = header.path("kid").asText(null);
            return (kid != null && !kid.isBlank()) ? kid : null;
        } catch (GatewayAuthException e) {
            throw e;
        } catch (Exception e) {
            throw new GatewayAuthException(401, "MALFORMED_TOKEN", "Malformed JWT header");
        }
    }
}


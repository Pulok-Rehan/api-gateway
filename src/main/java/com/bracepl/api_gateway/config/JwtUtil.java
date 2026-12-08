package com.bracepl.api_gateway.config;

import com.bracepl.api_gateway.security.AuthenticatedUser;
import com.bracepl.api_gateway.security.JwtTokenValidator;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

/**
 * Thin facade delegating to {@link JwtTokenValidator} (JWKS-backed strict RS256 verification).
 */
@Component
@RequiredArgsConstructor
public class JwtUtil {

    private final JwtTokenValidator jwtTokenValidator;

    public Mono<AuthenticatedUser> validateToken(String token) {
        return jwtTokenValidator.validate(token);
    }
}

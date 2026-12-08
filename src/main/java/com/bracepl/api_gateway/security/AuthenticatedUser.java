package com.bracepl.api_gateway.security;

import java.time.Instant;
import java.util.List;

public record AuthenticatedUser(
        String userId,
        String publicId,
        String mobileNumber,
        String email,
        String investorCode,
        String userType,
        List<String> roles,
        String tokenId,
        Long tokenVersion,
        Instant expiresAt
) {}

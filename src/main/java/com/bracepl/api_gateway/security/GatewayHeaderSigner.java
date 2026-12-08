package com.bracepl.api_gateway.security;

import com.bracepl.api_gateway.config.GatewayAuthProperties;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

@Component
@RequiredArgsConstructor
public class GatewayHeaderSigner {

    private final GatewayAuthProperties props;

    public String sign(String userId, String investorCode, String roles, long epochSeconds) {
        String secret = props.getGatewaySigningSecret();
        if (secret == null || secret.isBlank()) {
            return "";
        }
        try {
            String payload = safe(userId) + "|" + safe(investorCode) + "|" + safe(roles) + "|" + epochSeconds;
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] raw = mac.doFinal(payload.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(raw);
        } catch (Exception e) {
            throw new IllegalStateException("Failed computing gateway header HMAC", e);
        }
    }

    private String safe(String v) {
        return v == null ? "" : v;
    }
}


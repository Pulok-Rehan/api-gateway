package com.bracepl.api_gateway.security;

import lombok.Getter;

@Getter
public class GatewayAuthException extends RuntimeException {
    private final int httpStatus;
    private final String code;

    public GatewayAuthException(int httpStatus, String code, String message) {
        super(message);
        this.httpStatus = httpStatus;
        this.code = code;
    }
}


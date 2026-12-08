package com.bracepl.api_gateway.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.util.Arrays;
import java.util.List;

@Configuration
public class CorsConfig {

    @Value("${frontEndUrl}")
    private String frontEndUrl;

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    public WebFilter corsFilter() {
        CorsConfiguration config = new CorsConfiguration();
        config.setAllowedOriginPatterns(
                Arrays.stream(frontEndUrl.split(","))
                        .map(String::trim)
                        .filter(s -> !s.isEmpty())
                        .toList()
        );
        config.setAllowedMethods(Arrays.asList(
                "GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"
        ));
        config.setAllowedHeaders(List.of("*"));
        config.setExposedHeaders(List.of("Authorization", "Content-Disposition"));
        config.setAllowCredentials(true);
        config.setMaxAge(3600L);

        return (ServerWebExchange exchange, WebFilterChain chain) -> {
            ServerHttpRequest request = exchange.getRequest();
            ServerHttpResponse response = exchange.getResponse();

            String origin = request.getHeaders().getOrigin();
            if (origin == null || origin.isEmpty()) {
                return chain.filter(exchange);
            }

            String allowedOrigin = config.checkOrigin(origin);
            if (allowedOrigin == null) {
                // Origin not allowed: pass through, browser will block if needed.
                return chain.filter(exchange);
            }

            // Overwrite (not append) the CORS headers just before the response is
            // committed. This guarantees a single value even when downstream
            // microservices also set Access-Control-* headers.
            response.beforeCommit(() -> {
                HttpHeaders headers = response.getHeaders();
                headers.set(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, allowedOrigin);
                headers.set(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS, "true");
                headers.set(HttpHeaders.VARY, "Origin");
                List<String> reqHeaders = request.getHeaders().getAccessControlRequestHeaders();
                if (reqHeaders != null && !reqHeaders.isEmpty()) {
                    headers.set(HttpHeaders.ACCESS_CONTROL_ALLOW_HEADERS, String.join(",", reqHeaders));
                }
                return Mono.empty();
            });

            // Handle preflight OPTIONS directly, without routing downstream.
            boolean isPreflight = HttpMethod.OPTIONS.equals(request.getMethod())
                    && request.getHeaders().containsKey(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD);
            if (isPreflight) {
                response.setStatusCode(HttpStatus.OK);
                HttpHeaders headers = response.getHeaders();
                headers.set(HttpHeaders.ACCESS_CONTROL_ALLOW_METHODS, String.join(",", config.getAllowedMethods()));
                headers.set(HttpHeaders.ACCESS_CONTROL_MAX_AGE, String.valueOf(config.getMaxAge()));
                List<String> reqHeaders = request.getHeaders().getAccessControlRequestHeaders();
                headers.set(HttpHeaders.ACCESS_CONTROL_ALLOW_HEADERS,
                        reqHeaders != null && !reqHeaders.isEmpty() ? String.join(",", reqHeaders) : "*");
                return response.setComplete();
            }

            return chain.filter(exchange);
        };
    }
}

package com.bracepl.api_gateway.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

@Component
public class LoggingFilter implements GlobalFilter, Ordered {

    private static final Logger logger = LoggerFactory.getLogger(LoggingFilter.class);

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        String method = exchange.getRequest().getMethod() != null
                ? exchange.getRequest().getMethod().name()
                : "UNKNOWN";
        // Log path only (never query strings, Authorization headers, or tokens)
        String path = exchange.getRequest().getURI().getPath();
        String corrId = exchange.getRequest().getHeaders().getFirst("X-Correlation-Id");

        logger.info("[corrId={}] Incoming request: {} {}", corrId, method, path);

        return chain.filter(exchange)
                .doOnSuccess(unused ->
                        logger.info("[corrId={}] Completed {} {} -> {}", corrId, method, path, exchange.getResponse().getStatusCode())
                )
                .doOnError(error ->
                        logger.error("[corrId={}] Failed {} {}: {}", corrId, method, path, error.getMessage())
                );
    }

    @Override
    public int getOrder() {
        return -10;
    }
}

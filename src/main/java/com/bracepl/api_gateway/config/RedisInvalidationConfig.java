package com.bracepl.api_gateway.config;

import com.bracepl.api_gateway.security.GatewayAuthzClient;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.ReactiveRedisConnectionFactory;
import org.springframework.data.redis.listener.ChannelTopic;
import org.springframework.data.redis.listener.ReactiveRedisMessageListenerContainer;

@Slf4j
@Configuration
@ConditionalOnProperty(prefix = "app.auth", name = "redis-enabled", havingValue = "true", matchIfMissing = true)
public class RedisInvalidationConfig {

    @Bean
    public ReactiveRedisMessageListenerContainer cacheInvalidationListener(
            ReactiveRedisConnectionFactory connectionFactory,
            GatewayAuthProperties props,
            GatewayAuthzClient authzClient) {
        ReactiveRedisMessageListenerContainer container = new ReactiveRedisMessageListenerContainer(connectionFactory);
        container.receive(ChannelTopic.of(props.getCacheInvalidationChannel()))
                .doOnNext(msg -> {
                    log.info("Received RBAC cache invalidation event: {}", msg.getMessage());
                    authzClient.clearLocalCaches();
                })
                .doOnError(err -> log.warn("Redis invalidation listener error: {}", err.getMessage()))
                .retry()
                .subscribe();
        return container;
    }
}


package com.inmaytide.orbit.authorization.oauth2.service;

import com.inmaytide.orbit.framework.security.configuration.SecurityProperties;
import jakarta.annotation.Nonnull;
import lombok.Getter;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.serializer.JdkSerializationRedisSerializer;
import org.springframework.data.redis.serializer.StringRedisSerializer;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.keygen.Base64StringKeyGenerator;
import org.springframework.security.crypto.keygen.StringKeyGenerator;
import org.springframework.stereotype.Component;
import org.springframework.util.Assert;

import java.time.Duration;
import java.util.Base64;

/**
 * Stores short-lived login authentication state used by the OAuth2 authorization endpoint.
 *
 * @author inmaytide
 * @since 2026/11/20
 */
@Getter
@Component
public class LoginAuthenticationTokenService {

    private static final String REDIS_KEY_PREFIX = "orbit:authentication:";

    private static final String REPLACED_KEY_PREFIX = "orbit:authentication:replaced:";

    private static final StringKeyGenerator TOKEN_GENERATOR = new Base64StringKeyGenerator(Base64.getUrlEncoder().withoutPadding(), 32);

    private final RedisTemplate<String, Authentication> redisTemplate;

    private final StringRedisTemplate markerRedisTemplate;

    private final Duration validity;

    @Autowired
    public LoginAuthenticationTokenService(RedisConnectionFactory connectionFactory, SecurityProperties properties) {
        this(createRedisTemplate(connectionFactory), createMarkerRedisTemplate(connectionFactory),
                Duration.ofSeconds(Math.max(1, properties.getAuthorization().getSessionIdleTimeoutSeconds())));
    }

    LoginAuthenticationTokenService(RedisTemplate<String, Authentication> redisTemplate,
                                    StringRedisTemplate markerRedisTemplate,
                                    Duration validity) {
        this.redisTemplate = redisTemplate;
        this.markerRedisTemplate = markerRedisTemplate;
        this.validity = validity;
    }

    public String store(@Nonnull Authentication authentication) {
        Assert.notNull(authentication, "authentication cannot be null");
        String token = TOKEN_GENERATOR.generateKey();
        redisTemplate.opsForValue().set(buildCacheKey(token), authentication, validity);
        return token;
    }

    public @Nullable Authentication find(@Nonnull String token) {
        Assert.hasText(token, "token cannot be empty");
        return redisTemplate.opsForValue().get(buildCacheKey(token));
    }

    /**
     * 滑动续期：每次使用登录会话时重新计算过期时间。
     */
    public void renew(@Nonnull String token) {
        Assert.hasText(token, "token cannot be empty");
        redisTemplate.expire(buildCacheKey(token), validity);
    }

    public void remove(@Nonnull String token) {
        Assert.hasText(token, "token cannot be empty");
        redisTemplate.delete(buildCacheKey(token));
    }

    /**
     * 标记登录会话已被其他位置的登录替换，供旧会话下次访问授权端点时识别并提示。
     */
    public void markReplaced(@Nonnull String token) {
        Assert.hasText(token, "token cannot be empty");
        markerRedisTemplate.opsForValue().set(buildReplacedKey(token), "1", validity);
    }

    public boolean isReplaced(@Nonnull String token) {
        Assert.hasText(token, "token cannot be empty");
        return Boolean.TRUE.equals(markerRedisTemplate.hasKey(buildReplacedKey(token)));
    }

    private static String buildCacheKey(String token) {
        return REDIS_KEY_PREFIX + token;
    }

    private static String buildReplacedKey(String token) {
        return REPLACED_KEY_PREFIX + token;
    }

    private static RedisTemplate<String, Authentication> createRedisTemplate(RedisConnectionFactory connectionFactory) {
        RedisTemplate<String, Authentication> template = new RedisTemplate<>();
        template.setConnectionFactory(connectionFactory);
        template.setKeySerializer(StringRedisSerializer.UTF_8);
        template.setValueSerializer(new JdkSerializationRedisSerializer());
        template.afterPropertiesSet();
        return template;
    }

    private static StringRedisTemplate createMarkerRedisTemplate(RedisConnectionFactory connectionFactory) {
        StringRedisTemplate template = new StringRedisTemplate();
        template.setConnectionFactory(connectionFactory);
        template.afterPropertiesSet();
        return template;
    }
}

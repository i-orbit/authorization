package com.inmaytide.orbit.authorization.oauth2.authentication;

import com.inmaytide.orbit.authorization.service.TenantStatusService;
import com.inmaytide.orbit.authorization.service.UserActivityService;
import com.inmaytide.orbit.authorization.service.UserService;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.util.StringUtils;
import com.inmaytide.orbit.framework.core.utils.HttpUtils;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.http.server.ServletServerHttpResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenIntrospection;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenIntrospectionAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.http.converter.OAuth2TokenIntrospectionHttpMessageConverter;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;

import java.io.IOException;

/**
 * @author inmaytide
 * @since 2024/4/23
 */
@RequiredArgsConstructor
public class CustomizedOAuth2TokenIntrospectionAuthenticationSuccessHandler implements AuthenticationSuccessHandler {

    private final HttpMessageConverter<OAuth2TokenIntrospection> tokenIntrospectionHttpResponseConverter = new OAuth2TokenIntrospectionHttpMessageConverter();

    private final UserActivityService userActivityService;

    private final TenantStatusService tenantStatusService;

    private final UserService userService;

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response, Authentication authentication) throws IOException, ServletException {
        OAuth2TokenIntrospectionAuthenticationToken tokenIntrospectionAuthentication = (OAuth2TokenIntrospectionAuthenticationToken) authentication;
        OAuth2TokenIntrospection tokenClaims = resolveTokenClaims(tokenIntrospectionAuthentication.getTokenClaims());
        ServletServerHttpResponse httpResponse = new ServletServerHttpResponse(response);
        this.tokenIntrospectionHttpResponseConverter.write(tokenClaims, null, httpResponse);

        if (tokenClaims.isActive()) {
            String ipAddress = HttpUtils.getClientIpAddress(request);
            Thread.ofVirtual().start(() -> userActivityService.cacheUserActivity(ipAddress, tokenClaims));
        }
    }

    private OAuth2TokenIntrospection resolveTokenClaims(OAuth2TokenIntrospection tokenClaims) {
        if (!tokenClaims.isActive()) return tokenClaims;
        String tenantId = tokenClaims.getClaimAsString("tenantId");
        if (!tenantStatusService.isActive(tenantId)) {
            return OAuth2TokenIntrospection.builder(false).build();
        }
        if (!StringUtils.hasText(tenantId)) return tokenClaims;
        return userService.getActiveTenantAuthorities(tokenClaims.getUsername(), tenantId)
                .map(authorities -> OAuth2TokenIntrospection.builder(true).claims(claims -> {
                    claims.putAll(tokenClaims.getClaims());
                    claims.put("authorities", authorities.stream().map(GrantedAuthority::getAuthority).toList());
                }).build())
                .orElseGet(() -> OAuth2TokenIntrospection.builder(false).build());
    }

}

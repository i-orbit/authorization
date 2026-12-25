package com.inmaytide.orbit.authorization.service;

import com.inmaytide.orbit.authorization.domain.User;
import org.springframework.security.core.GrantedAuthority;

import java.util.List;
import java.util.Optional;

/**
 * @author inmaytide
 * @since 2026/11/19
 */
public interface UserService {

    /** Returns whether the verified user's temporary hash was replaced with the supplied hash. */
    boolean initializePassword(User user, String replacement);

    Optional<User> getByUsername(String username);

    List<GrantedAuthority> getAuthorities(String userId);

    /** Returns current authorities for an active account matching the token's tenant. */
    Optional<List<GrantedAuthority>> getActiveTenantAuthorities(String userId, String tenantId);

}

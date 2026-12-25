package com.inmaytide.orbit.authorization.service.impl;

import com.inmaytide.orbit.authorization.domain.User;
import com.inmaytide.orbit.authorization.repository.UserRepository;
import com.inmaytide.orbit.authorization.service.UserService;
import com.inmaytide.orbit.framework.security.configuration.SecurityProperties;
import com.inmaytide.orbit.framework.core.enums.UserStatus;
import com.inmaytide.orbit.framework.security.SecurityUtils;
import lombok.RequiredArgsConstructor;
import org.apache.commons.lang3.StringUtils;
import org.apache.commons.lang3.Strings;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * @author inmaytide
 * @since 2026/11/19
 */
@Service
@RequiredArgsConstructor
public class UserServiceImpl implements UserService {

    private final UserRepository repository;

    private final SecurityProperties properties;

    @Override
    public boolean initializePassword(User user, String replacement) {
        return repository.initializePassword(user.getId(), user.getStatus().getValue(), user.getPassword(), replacement) == 1;
    }

    @Override
    public Optional<User> getByUsername(String username) {
        if (StringUtils.isBlank(username)) {
            return Optional.empty();
        }
        return repository.findIdByUsername(username).flatMap(repository::findById);
    }

    @Override
    public List<GrantedAuthority> getAuthorities(String userId) {
        if (StringUtils.isBlank(userId)) {
            return List.of();
        }
        return repository.findById(userId).filter(UserServiceImpl::isAvailable)
                .map(this::loadAuthorities).orElseGet(List::of);
    }

    @Override
    public Optional<List<GrantedAuthority>> getActiveTenantAuthorities(String userId, String tenantId) {
        if (StringUtils.isAnyBlank(userId, tenantId)) return Optional.empty();
        return repository.findById(userId)
                .filter(user -> isAvailable(user) && user.getStatus() != null && tenantId.equals(user.getTenantId()))
                .map(this::loadAuthorities);
    }

    /** Checks whether the supplied user has not been deleted or disabled. */
    private static boolean isAvailable(User user) {
        return !user.isPasswordChangeRequired() && Integer.valueOf(0).equals(user.getDeleted())
                && user.getStatus() != UserStatus.DISABLED && user.getStatus() != UserStatus.LOCKED;
    }

    /** Resolves the supplied account's current role and permission authorities. */
    private List<GrantedAuthority> loadAuthorities(User user) {
        String userId = user.getId();
        Stream<String> roles = repository.findRoleCodesByUserId(userId).stream()
                .filter(StringUtils::isNotBlank)
                .map(UserServiceImpl::asRoleAuthority);
        Stream<String> permissions = repository.findPermissionCodesByUserId(userId).stream()
                .filter(StringUtils::isNotBlank)
                .map(String::trim);
        List<GrantedAuthority> res = Stream.concat(roles, permissions)
                .distinct()
                .map(SimpleGrantedAuthority::new)
                .map(GrantedAuthority.class::cast)
                .collect(Collectors.toList());
        if (properties.getSuperAdministrator().isEnabled() && Strings.CS.equals(user.getUsername(), properties.getSuperAdministrator().getUsername())) {
            res.add(new SimpleGrantedAuthority(asRoleAuthority(SecurityUtils.ROLE_SUPER_ADMIN)));
        }
        return res;
    }

    private static String asRoleAuthority(String roleCode) {
        String authority = roleCode.trim();
        return authority.startsWith("ROLE_") ? authority : "ROLE_" + authority;
    }

}

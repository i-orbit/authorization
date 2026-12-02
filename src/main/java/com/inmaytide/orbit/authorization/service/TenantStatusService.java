package com.inmaytide.orbit.authorization.service;

import com.inmaytide.orbit.authorization.domain.User;

/**
 * @author inmaytide
 * @since 2026/12/1
 */
public interface TenantStatusService {

    void ensureTenantAvailable(User user);

    boolean isActive(String tenantId);

}

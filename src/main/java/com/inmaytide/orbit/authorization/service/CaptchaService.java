package com.inmaytide.orbit.authorization.service;

import com.inmaytide.orbit.authorization.domain.CaptchaChallenge;

/**
 * 滑块拼图验证码。
 *
 * @author inmaytide
 * @since 2026/11/27
 */
public interface CaptchaService {

    CaptchaChallenge createChallenge();

    /**
     * 校验滑块位置。挑战为一次性使用，无论成功失败都会失效。
     */
    default boolean verify(String id, Integer x) {
        return verify(id, x, true);
    }

    /**
     * 校验滑块位置。
     *
     * @param consume 校验成功后是否立即失效。登录时如果发现账号已在其他地方登录，
     *                需要保留挑战，等待用户确认强制登录后复用同一个验证码，
     *                此时传入 false，并在最终结果确定后调用 {@link #invalidate(String)}。
     */
    boolean verify(String id, Integer x, boolean consume);

    /**
     * 使指定验证码挑战立即失效。
     */
    void invalidate(String id);
}

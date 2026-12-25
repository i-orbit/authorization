package com.inmaytide.orbit.authorization.domain;

import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;

class LoginRequestTests {

    @Test
    void parsesForcedReplacementAndLegacyAliasesFromJson() {
        JsonMapper mapper = JsonMapper.builder().build();

        LoginRequest legacyJson = mapper.readValue("""
                {
                  "username": "alice",
                  "password": "secret",
                  "platform": "WEB",
                  "newPassword": "replacement",
                  "forcedReplacement": 1
                }
                """, LoginRequest.class);
        LoginRequest typoJson = mapper.readValue("""
                {
                  "username": "alice",
                  "password": "secret",
                  "platform": "WEB",
                  "forceReplacemnt": true
                }
                """, LoginRequest.class);

        assertThat(legacyJson.getNewPassword()).isEqualTo("replacement");
        assertThat(legacyJson.toString()).doesNotContain("secret", "replacement");
        assertThat(legacyJson.isForcedReplacement()).isTrue();
        assertThat(typoJson.isForcedReplacement()).isTrue();
    }
}

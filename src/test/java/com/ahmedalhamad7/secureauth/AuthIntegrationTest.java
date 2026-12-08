package com.ahmedalhamad7.secureauth;

import com.ahmedalhamad7.secureauth.user.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.jwk.source.ImmutableSecret;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import javax.crypto.spec.SecretKeySpec;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AuthIntegrationTest {
    private static final String EMAIL = "user@example.test";
    private static final String PASSWORD = "ExamplePassword123!"; // Test fixture only.
    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    @Autowired UserRepository users;
    @Autowired PasswordEncoder passwords;
    @Autowired JwtEncoder encoder;

    @BeforeEach void cleanDatabase() { users.deleteAll(); }

    @Test void registrationHashesPasswordAndAssignsUserRole() throws Exception {
        mvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON)
                .content(body(EMAIL, PASSWORD)))
            .andExpect(status().isCreated()).andExpect(jsonPath("$.role").value("USER"))
            .andExpect(jsonPath("$.passwordHash").doesNotExist())
            .andExpect(jsonPath("$.password").doesNotExist());
        var user = users.findByEmail(EMAIL).orElseThrow();
        assertNotEquals(PASSWORD, user.getPasswordHash());
        assertTrue(passwords.matches(PASSWORD, user.getPasswordHash()));
        assertEquals(Role.USER, user.getRole());
    }

    @Test void duplicateEmailIsRejectedCaseInsensitively() throws Exception {
        register();
        mvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON)
                .content(body("USER@example.test", PASSWORD))).andExpect(status().isConflict());
    }

    @Test void invalidInputIsRejected() throws Exception {
        mvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON)
                .content(body("not-an-email", "short"))).andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.fields.email").exists()).andExpect(jsonPath("$.fields.password").exists());
    }

    @Test void bcryptByteLimitIsEnforced() throws Exception {
        mvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON)
                .content(body(EMAIL, "é".repeat(40)))).andExpect(status().isBadRequest());
    }

    @Test void registrationCannotAssignAdminRole() throws Exception {
        mvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("email", EMAIL, "password", PASSWORD, "role", "ADMIN"))))
            .andExpect(status().isBadRequest());
        assertEquals(0, users.count());
    }

    @Test void loginReturnsTokenThatAuthorizesOwnProfile() throws Exception {
        register();
        String token = login(EMAIL, PASSWORD);
        mvc.perform(get("/api/users/me").header("Authorization", "Bearer " + token))
            .andExpect(status().isOk()).andExpect(jsonPath("$.email").value(EMAIL))
            .andExpect(jsonPath("$.role").value("USER")).andExpect(jsonPath("$.passwordHash").doesNotExist());
    }

    @Test void wrongPasswordAndUnknownAccountReturnSameError() throws Exception {
        register();
        String wrong = mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content(body(EMAIL, "incorrect-password"))).andExpect(status().isUnauthorized())
            .andReturn().getResponse().getContentAsString();
        String unknown = mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content(body("unknown@example.test", PASSWORD))).andExpect(status().isUnauthorized())
            .andReturn().getResponse().getContentAsString();
        assertEquals(wrong, unknown);
    }

    @Test void missingTokenIsUnauthorized() throws Exception {
        mvc.perform(get("/api/users/me")).andExpect(status().isUnauthorized());
    }

    @Test void userCannotAccessAdminEndpoint() throws Exception {
        register();
        mvc.perform(get("/api/admin/status").header("Authorization", "Bearer " + login(EMAIL, PASSWORD)))
            .andExpect(status().isForbidden());
    }

    @Test void adminCanAccessAdminEndpoint() throws Exception {
        // Fixture creates admin out of band, never through public registration.
        users.saveAndFlush(new AppUser("admin@example.test", passwords.encode(PASSWORD), Role.ADMIN));
        mvc.perform(get("/api/admin/status").header("Authorization", "Bearer " + login("admin@example.test", PASSWORD)))
            .andExpect(status().isOk()).andExpect(jsonPath("$.access").value("ADMIN"));
    }

    @Test void malformedTokenIsRejected() throws Exception {
        reject("not-a-jwt");
    }

    @Test void expiredTokenIsRejected() throws Exception {
        reject(signed(encoder, "secure-auth-test", "secure-auth-test-client", Instant.now().minusSeconds(120)));
    }

    @Test void wrongIssuerIsRejected() throws Exception {
        reject(signed(encoder, "untrusted-issuer", "secure-auth-test-client", Instant.now().plusSeconds(300)));
    }

    @Test void wrongAudienceIsRejected() throws Exception {
        reject(signed(encoder, "secure-auth-test", "another-service", Instant.now().plusSeconds(300)));
    }

    @Test void wrongSignatureIsRejected() throws Exception {
        byte[] otherKey = new byte[32];
        java.util.Arrays.fill(otherKey, (byte) 7);
        JwtEncoder other = new NimbusJwtEncoder(new ImmutableSecret<>(new SecretKeySpec(otherKey, "HmacSHA256")));
        reject(signed(other, "secure-auth-test", "secure-auth-test-client", Instant.now().plusSeconds(300)));
    }

    @Test void healthIsPublic() throws Exception {
        mvc.perform(get("/actuator/health")).andExpect(status().isOk()).andExpect(jsonPath("$.status").value("UP"));
    }

    private String body(String email, String password) throws Exception {
        return json.writeValueAsString(Map.of("email", email, "password", password));
    }
    private void register() throws Exception {
        mvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON).content(body(EMAIL, PASSWORD)))
            .andExpect(status().isCreated());
    }
    private String login(String email, String password) throws Exception {
        String response = mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON).content(body(email, password)))
            .andExpect(status().isOk()).andExpect(jsonPath("$.tokenType").value("Bearer"))
            .andExpect(jsonPath("$.expiresIn").value(900))
            .andReturn().getResponse().getContentAsString();
        return json.readTree(response).get("accessToken").asText();
    }
    private String signed(JwtEncoder signer, String issuer, String audience, Instant expires) {
        var claims = JwtClaimsSet.builder().issuer(issuer).audience(List.of(audience))
            .subject(UUID.randomUUID().toString()).issuedAt(Instant.now().minusSeconds(600))
            .expiresAt(expires).claim("role", "USER").build();
        return signer.encode(JwtEncoderParameters.from(JwsHeader.with(MacAlgorithm.HS256).build(), claims)).getTokenValue();
    }
    private void reject(String token) throws Exception {
        mvc.perform(get("/api/users/me").header("Authorization", "Bearer " + token)).andExpect(status().isUnauthorized());
    }
}

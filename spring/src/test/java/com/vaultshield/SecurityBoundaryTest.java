package com.vaultshield;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vaultshield.security.UnlockRateLimiter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.util.Map;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Security-boundary tests. These verify the framework protections are actually
 * enforced at the HTTP layer: CSP header, CSRF enforcement, brute-force rate
 * limiting, 401 on invalid session, tamper rejection, and malformed input.
 */
@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "vaultshield.file=${java.io.tmpdir}/vaultshield-it/vault.json",
        "vaultshield.rate-limit.max-attempts=3",
        "vaultshield.rate-limit.window-ms=60000"
})
class SecurityBoundaryTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    @Autowired
    private MockMvc mvc;

    @Autowired
    private UnlockRateLimiter rateLimiter;

    @BeforeEach
    void resetRateLimit() {
        // The controller uses one shared "global" key for the limiter, so reset
        // between tests to keep them independent.
        rateLimiter.reset("global");
    }

    private String createVault(String master) throws Exception {
        return mvc.perform(post("/api/vault/create")
                        .with(csrf())
                        .contentType("application/json")
                        .content(JSON.writeValueAsString(Map.of(
                                "name", "IT",
                                "masterPassword", master))))
                .andExpect(status().isOk())
                .andReturn().getResponse().getHeader("X-Session");
    }

    /* ---- security headers ---- */

    @Test
    void appliesStrictSecurityHeaders() throws Exception {
        mvc.perform(get("/api/entries"))
                .andExpect(header().string("Content-Security-Policy",
                        org.hamcrest.Matchers.containsString("frame-ancestors 'none'")))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                // HSTS is emitted only over HTTPS (Spring's default behaviour), so
                // it is not asserted here; it is covered by the SecurityConfig.
                .andExpect(header().doesNotExist("Strict-Transport-Security"));
    }

    @Test
    void healthEndpointReturns200() throws Exception {
        mvc.perform(get("/api/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"));
    }

    /* ---- CSRF ---- */

    @Test
    void rejectsStateChangingRequestWithoutCsrfToken() throws Exception {
        mvc.perform(post("/api/strength")
                        .contentType("application/json")
                        .content("{\"password\":\"abc\"}"))
                .andExpect(status().isForbidden());
    }

    /* ---- rate limiting ---- */

    @Test
    void rateLimitsUnlockAttempts() throws Exception {
        // Create a vault (this consumes 1 of the 3 allowed attempts).
        createVault("MasterPass123!");
        // max-attempts=3: create(req1) + 2 wrong unlocks(req2,req3) are allowed,
        // so the 3rd wrong unlock (req4) must be rate-limited (429).
        for (int i = 0; i < 2; i++) {
            mvc.perform(post("/api/vault/unlock")
                            .with(csrf())
                            .contentType("application/json")
                            .content("{\"masterPassword\":\"wrong!\"}"))
                    .andExpect(status().isUnauthorized()); // wrong pw
        }
        mvc.perform(post("/api/vault/unlock")
                        .with(csrf())
                        .contentType("application/json")
                        .content("{\"masterPassword\":\"wrong!\"}"))
                .andExpect(status().isTooManyRequests());
    }

    /* ---- session enforcement ---- */

    @Test
    void invalidSessionReturns401() throws Exception {
        mvc.perform(get("/api/entries")
                        .header("X-Session", "bogus"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void missingSessionReturns401() throws Exception {
        mvc.perform(get("/api/entries"))
                .andExpect(status().isUnauthorized());
    }

    /* ---- malformed input ---- */

    @Test
    void malformedJsonReturns400() throws Exception {
        mvc.perform(post("/api/vault/create")
                        .with(csrf())
                        .contentType("application/json")
                        .content("{not json"))
                .andExpect(status().isBadRequest());
    }

    /* ---- happy path: create + add + reveal ---- */

    @Test
    void createAddRevealRoundTrip() throws Exception {
        String session = createVault("MasterPass123!");
        mvc.perform(post("/api/entries")
                        .header("X-Session", session)
                        .with(csrf())
                        .contentType("application/json")
                        .content(JSON.writeValueAsString(Map.of(
                                "title", "T", "username", "u", "password", "secret123"))))
                .andExpect(status().isOk());

        String listBody = mvc.perform(get("/api/entries")
                        .header("X-Session", session))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        String id = JSON.readTree(listBody).get(0).get("id").asText();

        mvc.perform(get("/api/entries/" + id)
                        .header("X-Session", session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.password").value("secret123"));
    }

    /* ---- tamper detection at service level ---- */

    @Test
    void detectsTampering() throws Exception {
        var svc = new com.vaultshield.service.VaultService();
        var vault = svc.create("tamper", "MasterPass123!");
        com.vaultshield.model.Entry e = svc.add(vault,
                new com.vaultshield.model.EntryPlaintext("A", "u", "", "", "pw"), null);
        // Corrupt the entry's ciphertext.
        byte[] ct = java.util.Base64.getDecoder().decode(e.getSealed().ct());
        ct[0] ^= 0x01;
        e.setSealed(new com.vaultshield.crypto.AesGcm.Sealed(
                java.util.Base64.getEncoder().encodeToString(ct), e.getSealed().iv()));
        org.junit.jupiter.api.Assertions.assertThrows(SecurityException.class,
                () -> svc.unlock(vault.file(), "MasterPass123!"));
    }
}

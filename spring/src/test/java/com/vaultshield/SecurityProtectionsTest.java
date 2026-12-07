package com.vaultshield;

import com.vaultshield.security.UnlockRateLimiter;
import com.vaultshield.service.SessionManager;
import com.vaultshield.service.VaultService;
import com.vaultshield.service.VaultService.UnlockedVault;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SecurityProtectionsTest {

    @Test
    void rateLimiterBlocksAfterThreshold() {
        UnlockRateLimiter limiter = new UnlockRateLimiter(3, 60_000);
        assertTrue(limiter.allow("1.2.3.4"));
        assertTrue(limiter.allow("1.2.3.4"));
        assertTrue(limiter.allow("1.2.3.4"));
        assertFalse(limiter.allow("1.2.3.4"));
        // different key not limited
        assertTrue(limiter.allow("5.6.7.8"));
    }

    @Test
    void rateLimiterWindowResets() throws Exception {
        UnlockRateLimiter limiter = new UnlockRateLimiter(2, 30);
        assertTrue(limiter.allow("k"));
        assertTrue(limiter.allow("k"));
        assertFalse(limiter.allow("k"));
        Thread.sleep(40);
        assertTrue(limiter.allow("k"));
    }

    @Test
    void sessionAutoLocksAfterInactivity() throws Exception {
        VaultService svc = new VaultService();
        UnlockedVault vault = svc.create("Test", "MasterPass123!");
        SessionManager manager = new SessionManager(30); // 30ms inactivity
        manager.register(vault);
        assertNotNull(manager.get(vault.sessionId()));
        Thread.sleep(50);
        assertThrows(SecurityException.class, () -> manager.get(vault.sessionId()));
    }

    @Test
    void sessionRejectsUnknownOrEmptyIds() throws Exception {
        SessionManager manager = new SessionManager(1000);
        assertThrows(SecurityException.class, () -> manager.get("nope"));
        assertThrows(SecurityException.class, () -> manager.get(null));
    }
}

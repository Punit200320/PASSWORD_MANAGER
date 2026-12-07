package com.vaultshield.service;

import com.vaultshield.service.VaultService.UnlockedVault;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

/**
 * In-memory session registry.
 *
 * Security properties:
 *  - Session IDs are always generated server-side (UUID) at unlock/create time;
 *    they are never accepted from the client. This prevents session fixation.
 *  - Sessions auto-lock after a configurable inactivity window (default 5 min).
 *    This bounds the time a stolen session token stays usable.
 *  - Unlocked DEKs exist only in memory, never on disk.
 */
@Component
public class SessionManager {

    private static final Logger log = LoggerFactory.getLogger(SessionManager.class);

    private final long autoLockMs;
    private final ConcurrentMap<String, Entry> sessions = new ConcurrentHashMap<>();

    public SessionManager(@Value("${vaultshield.auto-lock-ms:300000}") long autoLockMs) {
        this.autoLockMs = autoLockMs;
    }

    public void register(UnlockedVault vault) {
        sessions.put(vault.sessionId(), new Entry(vault, System.currentTimeMillis()));
    }

    /** Fetch a session, enforcing inactivity auto-lock. */
    public UnlockedVault get(String sessionId) {
        if (sessionId == null || sessionId.isEmpty()) {
            throw new SecurityException("No active session. Unlock first.");
        }
        Entry e = sessions.get(sessionId);
        if (e == null) throw new SecurityException("No active session. Unlock first.");

        long now = System.currentTimeMillis();
        if (now - e.lastAccess > autoLockMs) {
            sessions.remove(sessionId);
            log.debug("Session {} auto-locked due to inactivity", sessionId);
            throw new SecurityException("Session locked due to inactivity. Unlock again.");
        }
        e.lastAccess = now; // touch
        return e.vault;
    }

    public void lock(String sessionId) {
        if (sessionId != null) sessions.remove(sessionId);
    }

    public void lockAll() {
        sessions.clear();
    }

    public int activeSessions() {
        return sessions.size();
    }

    /** Periodically purge expired sessions (keeps the map bounded). */
    @Scheduled(fixedRateString = "${vaultshield.auto-lock-ms:300000}")
    public void purgeExpired() {
        long now = System.currentTimeMillis();
        sessions.entrySet().removeIf(en -> now - en.getValue().lastAccess > autoLockMs);
    }

    private static final class Entry {
        final UnlockedVault vault;
        volatile long lastAccess;
        Entry(UnlockedVault vault, long lastAccess) {
            this.vault = vault;
            this.lastAccess = lastAccess;
        }
    }
}

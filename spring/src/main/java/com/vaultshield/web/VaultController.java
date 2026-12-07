package com.vaultshield.web;

import com.vaultshield.model.Entry;
import com.vaultshield.model.EntryPlaintext;
import com.vaultshield.security.UnlockRateLimiter;
import com.vaultshield.service.SessionManager;
import com.vaultshield.service.VaultService;
import com.vaultshield.service.VaultService.UnlockedVault;
import com.vaultshield.store.VaultStore;
import com.vaultshield.web.dto.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import jakarta.validation.Valid;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

/**
 * REST API. Unlock/create return a session id sent back via the X-Session header.
 */
@RestController
@RequestMapping("/api")
public class VaultController {

    private final VaultService service;
    private final VaultStore store;
    private final SessionManager sessions;
    private final UnlockRateLimiter rateLimiter;
    private final Path vaultPath;

    public VaultController(VaultService service, VaultStore store, SessionManager sessions,
                           UnlockRateLimiter rateLimiter,
                           @Value("${vaultshield.file:${user.home}/.vaultshield/vault.json}") String path) {
        this.service = service;
        this.store = store;
        this.sessions = sessions;
        this.rateLimiter = rateLimiter;
        this.vaultPath = Path.of(path);
    }

    /** Liveness probe for orchestrators (Render health check). Returns 200.
     *  Does no I/O; the service is up if this responds. */
    @GetMapping("/health")
    public ResponseEntity<?> health() {
        return ResponseEntity.ok(Map.of("status", "UP"));
    }

    private UnlockedVault requireSession(String session) {
        return sessions.get(session);
    }

    @PostMapping("/vault/create")
    public ResponseEntity<?> create(@Valid @RequestBody CreateVaultRequest req) throws Exception {
        if (!rateLimiter.allow(rateKey())) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of("error", "Too many attempts. Try again later."));
        }
        UnlockedVault vault = service.create(req.name(), req.masterPassword());
        sessions.register(vault);
        store.write(vault.file(), vaultPath);
        return ok(vault.sessionId(), Map.of("meta", vault.file().getMeta(),
                "entries", 0, "session", vault.sessionId()));
    }

    @PostMapping("/vault/unlock")
    public ResponseEntity<?> unlock(@Valid @RequestBody UnlockRequest req) throws Exception {
        if (!rateLimiter.allow(rateKey())) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of("error", "Too many attempts. Try again later."));
        }
        if (!store.exists(vaultPath)) {
            return ResponseEntity.status(404).body(Map.of("error", "No vault found. Create one first."));
        }
        var file = store.read(vaultPath);
        UnlockedVault vault;
        try {
            vault = service.unlock(file, req.masterPassword());
        } catch (Exception e) {
            // wrong password or tampering: don't leak details, just 401
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("error", "Invalid master password or corrupt vault."));
        }
        sessions.register(vault);
        return ok(vault.sessionId(), Map.of("meta", vault.file().getMeta(),
                "entries", vault.file().getEntries().size(), "session", vault.sessionId()));
    }

    @GetMapping("/entries")
    public List<?> list(@RequestHeader HttpHeaders headers) {
        UnlockedVault vault = requireSession(session(headers));
        return service.list(vault).stream()
                .map(e -> Map.of("id", e.getId(), "label", e.getLabel(),
                        "createdAt", e.getCreatedAt(), "updatedAt", e.getUpdatedAt()))
                .toList();
    }

    @PostMapping("/entries")
    public ResponseEntity<?> add(@RequestHeader HttpHeaders headers, @Valid @RequestBody EntryRequest req)
            throws Exception {
        UnlockedVault vault = requireSession(session(headers));
        EntryPlaintext plain = new EntryPlaintext(req.title(), req.username(), req.url(), req.notes(), req.password());
        Entry e = service.add(vault, plain, req.label());
        store.write(vault.file(), vaultPath);
        return ResponseEntity.ok(Map.of("id", e.getId(), "label", e.getLabel()));
    }

    @GetMapping("/entries/{id}")
    public ResponseEntity<?> get(@RequestHeader HttpHeaders headers, @PathVariable String id) throws Exception {
        UnlockedVault vault = requireSession(session(headers));
        Entry e = service.get(vault, id);
        EntryPlaintext plain = service.reveal(vault, e);
        Map<String, Object> body = new java.util.HashMap<>();
        body.put("id", e.getId());
        body.put("label", e.getLabel());
        body.put("title", plain.title());
        body.put("username", plain.username());
        body.put("url", plain.url());
        body.put("notes", plain.notes());
        body.put("password", plain.password());
        return ResponseEntity.ok(body);
    }

    @PutMapping("/entries/{id}")
    public ResponseEntity<?> update(@RequestHeader HttpHeaders headers, @PathVariable String id,
                                    @Valid @RequestBody EntryRequest req) throws Exception {
        UnlockedVault vault = requireSession(session(headers));
        EntryPlaintext plain = new EntryPlaintext(req.title(), req.username(), req.url(), req.notes(), req.password());
        service.update(vault, id, plain, req.label());
        store.write(vault.file(), vaultPath);
        return ResponseEntity.ok(Map.of("ok", true));
    }

    @DeleteMapping("/entries/{id}")
    public ResponseEntity<?> remove(@RequestHeader HttpHeaders headers, @PathVariable String id) throws Exception {
        UnlockedVault vault = requireSession(session(headers));
        service.remove(vault, id);
        store.write(vault.file(), vaultPath);
        return ResponseEntity.ok(Map.of("ok", true));
    }

    @PostMapping("/master/change")
    public ResponseEntity<?> changeMaster(@RequestHeader HttpHeaders headers,
                                          @Valid @RequestBody ChangeMasterRequest req) throws Exception {
        UnlockedVault vault = requireSession(session(headers));
        service.changeMasterPassword(vault, req.newMasterPassword());
        store.write(vault.file(), vaultPath);
        return ResponseEntity.ok(Map.of("ok", true));
    }

    @PostMapping("/session/lock")
    public ResponseEntity<?> lock(@RequestHeader HttpHeaders headers) {
        sessions.lock(session(headers));
        return ResponseEntity.ok(Map.of("ok", true));
    }

    /** Generate a strong random password (CSPRNG). */
    @GetMapping("/generate")
    public ResponseEntity<?> generate(
            @RequestParam(defaultValue = "20") int length,
            @RequestParam(defaultValue = "true") boolean symbols,
            @RequestParam(defaultValue = "true") boolean numbers) {
        return ResponseEntity.ok(Map.of(
                "password", com.vaultshield.service.PasswordGenerator.generate(length, symbols, numbers)));
    }

    /** Evaluate master-password strength (advisory). */
    @PostMapping("/strength")
    public ResponseEntity<?> strength(@RequestBody Map<String, String> req) {
        String password = req.getOrDefault("password", "");
        com.vaultshield.service.PasswordPolicy.Assessment a =
                com.vaultshield.service.PasswordPolicy.assess(password);
        return ResponseEntity.ok(Map.of(
                "ok", a.ok(),
                "score", a.score(),
                "entropyBits", a.entropyBits(),
                "reasons", List.of(a.reasons())));
    }

    /**
     * Export/backup: returns the on-disk vault file. Every secret inside is
     * already AES-256-GCM sealed under the DEK, and the DEK itself is wrapped
     * under the Argon2id-derived KEK — so this file is encrypted at rest.
     * Requires an unlocked session so we only export a real vault.
     */
    @GetMapping("/export")
    public ResponseEntity<?> export(@RequestHeader HttpHeaders headers) throws Exception {
        UnlockedVault vault = requireSession(session(headers)); // ensures unlocked & valid
        if (!store.exists(vaultPath)) {
            return ResponseEntity.status(404).body(Map.of("error", "No vault on disk."));
        }
        // Read the raw JSON from disk (it is the encrypted vault file).
        String json = java.nio.file.Files.readString(vaultPath);
        return ResponseEntity.ok()
                .header("Content-Disposition", "attachment; filename=\"vaultshield.backup.json\"")
                .header("X-Vault-Backup", "encrypted-at-rest")
                .contentType(org.springframework.http.MediaType.APPLICATION_JSON)
                .body(json);
    }

    /** Save the master password in the OS keychain for convenient unlock. */
    @PostMapping("/keychain/remember")
    public ResponseEntity<?> rememberKeychain(@RequestHeader HttpHeaders headers,
                                             @RequestBody Map<String, String> req) throws Exception {
        requireSession(session(headers)); // must be unlocked to remember
        String vaultId = req.getOrDefault("vaultId", "default");
        String masterPassword = req.get("masterPassword");
        if (masterPassword == null || masterPassword.isEmpty()) {
            return ResponseEntity.badRequest().body(Map.of("error", "masterPassword is required"));
        }
        service.rememberUnlock(vaultId, masterPassword);
        return ResponseEntity.ok(Map.of("ok", true, "stored", service.hasStoredUnlock(vaultId)));
    }

    /** Forget the stored master password for a vault. */
    @DeleteMapping("/keychain/remember")
    public ResponseEntity<?> forgetKeychain(@RequestHeader HttpHeaders headers,
                                           @RequestParam(defaultValue = "default") String vaultId) {
        requireSession(session(headers));
        service.forgetUnlock(vaultId);
        return ResponseEntity.ok(Map.of("ok", true, "stored", service.hasStoredUnlock(vaultId)));
    }

    /** Check whether unlock material is stored in the OS keychain. */
    @GetMapping("/keychain/status")
    public ResponseEntity<?> keychainStatus(@RequestHeader HttpHeaders headers,
                                           @RequestParam(defaultValue = "default") String vaultId) {
        requireSession(session(headers));
        return ResponseEntity.ok(Map.of(
                "stored", service.hasStoredUnlock(vaultId),
                "available", service.usesOsKeychain()));
    }

    private String session(HttpHeaders headers) {
        String s = headers.getFirst("X-Session");
        if (s == null) throw new SecurityException("Missing X-Session header.");
        return s;
    }

    private String rateKey() {
        // In production behind a proxy this would use X-Forwarded-For; locally
        // we use the peer address via a request-scoped lookup. For simplicity we
        // use a shared key per server instance here (documented limitation).
        return "global";
    }

    private ResponseEntity<?> ok(String sessionId, Object body) {
        return ResponseEntity.ok()
                .header("X-Session", sessionId)
                .body(body);
    }
}

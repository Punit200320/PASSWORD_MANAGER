package com.vaultshield.service;

import com.vaultshield.crypto.AesGcm;
import com.vaultshield.crypto.AesGcm.Sealed;
import com.vaultshield.crypto.Argon2Kdf;
import com.vaultshield.crypto.Keyring;
import com.vaultshield.model.*;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.UUID;

/**
 * Vault operations. The unlocked DEK lives only in an {@link UnlockedVault}
 * (in-memory) — it is never serialized to disk.
 */
@Service
public class VaultService {

    private static final String INTEGRITY_CONTEXT = "vaultshield/integrity";
    private static final String ENTRY_AAD_PREFIX = "vaultshield/entry/";

    /**
     * An unlocked vault: the on-disk file plus the decrypted DEK in memory.
     */
    public record UnlockedVault(VaultFile file, byte[] dek, String sessionId) {}

    /** Create a new vault with a fresh random DEK wrapped under the KEK. */
    public UnlockedVault create(String name, String masterPassword) throws Exception {
        String salt = Argon2Kdf.newSalt();
        KdfParams kdf = KdfParams.argon2id(
                Argon2Kdf.MEMORY_KIB, Argon2Kdf.ITERATIONS, Argon2Kdf.PARALLELISM, salt);

        byte[] kek = Argon2Kdf.derive(masterPassword, salt);
        byte[] dek = new byte[AesGcm.KEY_BYTES];
        new java.security.SecureRandom().nextBytes(dek);
        Sealed wrappedDek = Keyring.wrapDek(kek, dek);

        String now = Instant.now().toString();
        VaultFile file = new VaultFile(
                new VaultMeta(1, name, now, now),
                kdf, wrappedDek, "", new java.util.ArrayList<>());
        UnlockedVault vault = new UnlockedVault(file, dek, UUID.randomUUID().toString());
        recomputeIntegrity(vault);
        return vault;
    }

    /** Unlock an existing vault. Throws on wrong master password or tampering. */
    public UnlockedVault unlock(VaultFile file, String masterPassword) throws Exception {
        byte[] kek = Argon2Kdf.derive(masterPassword, file.getKdf().salt(),
                file.getKdf().m(), file.getKdf().t(), file.getKdf().p());
        byte[] dek = Keyring.unwrapDek(kek, file.getWrappedDek()); // throws if wrong password
        UnlockedVault vault = new UnlockedVault(file, dek, UUID.randomUUID().toString());
        if (!verifyIntegrity(vault)) {
            throw new SecurityException("Vault integrity check failed: data was tampered with.");
        }
        return vault;
    }

    /** Change master password: re-derive KEK and re-wrap the SAME DEK. */
    public void changeMasterPassword(UnlockedVault vault, String newMasterPassword) throws Exception {
        String salt = Argon2Kdf.newSalt();
        KdfParams kdf = KdfParams.argon2id(
                Argon2Kdf.MEMORY_KIB, Argon2Kdf.ITERATIONS, Argon2Kdf.PARALLELISM, salt);
        byte[] newKek = Argon2Kdf.derive(newMasterPassword, salt);
        vault.file().setWrappedDek(Keyring.wrapDek(newKek, vault.dek()));
        vault.file().setKdf(kdf);
        recomputeIntegrity(vault);
    }

    // ---- Entry CRUD ----------------------------------------------------------

    public List<Entry> list(UnlockedVault vault) {
        return vault.file().getEntries().stream()
                .sorted(Comparator.comparing(Entry::getLabel, String.CASE_INSENSITIVE_ORDER))
                .toList();
    }

    public Entry get(UnlockedVault vault, String id) {
        return vault.file().getEntries().stream()
                .filter(e -> e.getId().equals(id))
                .findFirst().orElseThrow(() -> new IllegalArgumentException("Entry not found: " + id));
    }

    public EntryPlaintext reveal(UnlockedVault vault, Entry entry) throws Exception {
        byte[] raw = AesGcm.open(vault.dek(), entry.getSealed(), aad(entry.getId()));
        String json = new String(raw, StandardCharsets.UTF_8);
        return new com.fasterxml.jackson.databind.ObjectMapper().readValue(json, EntryPlaintext.class);
    }

    public Entry add(UnlockedVault vault, EntryPlaintext plain, String label) throws Exception {
        String id = UUID.randomUUID().toString();
        String now = Instant.now().toString();
        Sealed sealed = AesGcm.seal(vault.dek(), toJson(plain), aad(id));
        Entry entry = new Entry(id, now, now,
                label != null ? label : defaultLabel(plain), sealed);
        vault.file().getEntries().add(entry);
        recomputeIntegrity(vault);
        return entry;
    }

    public Entry update(UnlockedVault vault, String id, EntryPlaintext plain, String label) throws Exception {
        Entry entry = get(vault, id);
        entry.setSealed(AesGcm.seal(vault.dek(), toJson(plain), aad(id)));
        entry.setUpdatedAt(Instant.now().toString());
        if (label != null) entry.setLabel(label);
        recomputeIntegrity(vault);
        return entry;
    }

    public void remove(UnlockedVault vault, String id) throws Exception {
        List<Entry> entries = vault.file().getEntries();
        boolean removed = entries.removeIf(e -> e.getId().equals(id));
        if (!removed) throw new IllegalArgumentException("Entry not found: " + id);
        recomputeIntegrity(vault);
    }

    // ---- Integrity / tamper detection ----------------------------------------

    private static String canonical(List<Entry> entries) {
        List<Entry> sorted = entries.stream()
                .sorted(Comparator.comparing(Entry::getId))
                .toList();
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < sorted.size(); i++) {
            Entry e = sorted.get(i);
            if (i > 0) sb.append(',');
            sb.append('{').append("\"id\":\"").append(e.getId())
              .append("\",\"label\":\"").append(escape(e.getLabel() != null ? e.getLabel() : ""))
              .append("\",\"sealed\":").append(sealedJson(e.getSealed()))
              .append('}');
        }
        sb.append(']');
        return sb.toString();
    }

    private static String sealedJson(Sealed s) {
        return "{\"ct\":\"" + s.ct() + "\",\"iv\":\"" + s.iv() + "\"}";
    }

    private static String escape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private static byte[] integrityKey(byte[] dek) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(dek, "HmacSHA256"));
        return mac.doFinal(INTEGRITY_CONTEXT.getBytes(StandardCharsets.UTF_8));
    }

    private boolean verifyIntegrity(UnlockedVault vault) throws Exception {
        String expected = hmac(vault, canonical(vault.file().getEntries()));
        return expected.equals(vault.file().getIntegrity());
    }

    private void recomputeIntegrity(UnlockedVault vault) throws Exception {
        vault.file().setIntegrity(hmac(vault, canonical(vault.file().getEntries())));
        VaultMeta old = vault.file().getMeta();
        vault.file().setMeta(new VaultMeta(
                old.version(), old.name(), old.createdAt(), Instant.now().toString()));
    }

    private String hmac(UnlockedVault vault, String data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(integrityKey(vault.dek()), "HmacSHA256"));
        return Base64.getEncoder().encodeToString(mac.doFinal(data.getBytes(StandardCharsets.UTF_8)));
    }

    // ---- Helpers ---------------------------------------------------------------

    private static byte[] aad(String id) {
        return (ENTRY_AAD_PREFIX + id).getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] toJson(EntryPlaintext plain) throws Exception {
        return new com.fasterxml.jackson.databind.ObjectMapper()
                .writeValueAsBytes(plain);
    }

    private static String defaultLabel(EntryPlaintext plain) {
        String label = (plain.title() != null && !plain.title().isEmpty()) ? plain.title()
                : plain.username() != null ? plain.username()
                : plain.url() != null ? plain.url() : "Entry";
        return label.length() > 120 ? label.substring(0, 120) : label;
    }
}

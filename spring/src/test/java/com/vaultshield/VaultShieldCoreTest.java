package com.vaultshield;

import com.vaultshield.crypto.AesGcm;
import com.vaultshield.crypto.AesGcm.Sealed;
import com.vaultshield.crypto.Argon2Kdf;
import com.vaultshield.service.PasswordPolicy;
import com.vaultshield.service.VaultService;
import com.vaultshield.service.VaultService.UnlockedVault;
import com.vaultshield.model.Entry;
import com.vaultshield.model.EntryPlaintext;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

class VaultShieldCoreTest {

    private static final String MASTER = "Correct Horse Battery Staple! 2024";
    private static final byte[] KEY = new byte[32];
    static { new java.security.SecureRandom().nextBytes(KEY); }

    @Test
    void aesRoundTrip() throws Exception {
        Sealed s = AesGcm.INSTANCE.seal(KEY, "super secret".getBytes(StandardCharsets.UTF_8), null);
        byte[] open = AesGcm.INSTANCE.open(KEY, s, null);
        assertEquals("super secret", new String(open, StandardCharsets.UTF_8));
    }

    @Test
    void aesRejectsTamperedCiphertext() throws Exception {
        Sealed s = AesGcm.INSTANCE.seal(KEY, "message".getBytes(StandardCharsets.UTF_8), null);
        byte[] ct = Base64.getDecoder().decode(s.ct());
        ct[0] ^= 0x01;
        Sealed tampered = new Sealed(Base64.getEncoder().encodeToString(ct), s.iv());
        assertThrows(Exception.class, () -> AesGcm.INSTANCE.open(KEY, tampered, null));
    }

    @Test
    void aesRejectsWrongKey() throws Exception {
        Sealed s = AesGcm.INSTANCE.seal(KEY, "msg".getBytes(StandardCharsets.UTF_8), null);
        byte[] other = new byte[32];
        new java.security.SecureRandom().nextBytes(other);
        assertThrows(Exception.class, () -> AesGcm.INSTANCE.open(other, s, null));
    }

    @Test
    void argon2DerivesStableKey() throws Exception {
        String salt = Argon2Kdf.INSTANCE.newSalt();
        byte[] k1 = Argon2Kdf.INSTANCE.derive(MASTER, salt);
        byte[] k2 = Argon2Kdf.INSTANCE.derive(MASTER, salt);
        assertEquals(32, k1.length);
        assertArrayEquals(k1, k2);
    }

    @Test
    void argon2DifferentSaltsDifferentKeys() throws Exception {
        byte[] k1 = Argon2Kdf.INSTANCE.derive(MASTER, Argon2Kdf.INSTANCE.newSalt());
        byte[] k2 = Argon2Kdf.INSTANCE.derive(MASTER, Argon2Kdf.INSTANCE.newSalt());
        assertFalse(java.util.Arrays.equals(k1, k2));
    }

    @Test
    void createUnlockWithWrongPasswordRejected() throws Exception {
        VaultService svc = new VaultService();
        UnlockedVault vault = svc.create("Test", MASTER);
        assertThrows(Exception.class, () -> svc.unlock(vault.file(), "wrong password!!!"));
        UnlockedVault unlocked = svc.unlock(vault.file(), MASTER);
        assertEquals(0, svc.list(unlocked).size());
    }

    @Test
    void detectsTampering() throws Exception {
        VaultService svc = new VaultService();
        UnlockedVault vault = svc.create("Test", MASTER);
        Entry e = svc.add(vault,
                new EntryPlaintext("A", "u", "", "", "secret123"), null);
        byte[] ct = Base64.getDecoder().decode(e.getSealed().ct());
        ct[0] ^= 0x01;
        e.setSealed(new Sealed(Base64.getEncoder().encodeToString(ct), e.getSealed().iv()));
        assertThrows(SecurityException.class, () -> svc.unlock(vault.file(), MASTER));
    }

    @Test
    void changeMasterPreservesData() throws Exception {
        VaultService svc = new VaultService();
        UnlockedVault vault = svc.create("Test", MASTER);
        Entry e = svc.add(vault, new EntryPlaintext("A", "u", "", "", "secret123"), null);
        String before = svc.reveal(vault, e).password();
        svc.changeMasterPassword(vault, "New Master Password! 999");
        UnlockedVault unlocked = svc.unlock(vault.file(), "New Master Password! 999");
        Entry e2 = svc.get(unlocked, e.getId());
        assertEquals(before, svc.reveal(unlocked, e2).password());
    }

    @Test
    void policyFlagsWeakPasswords() {
        assertFalse(PasswordPolicy.assess("1234").ok());
        assertTrue(PasswordPolicy.assess("This is a strong Passphrase! 2024").ok());
    }
}

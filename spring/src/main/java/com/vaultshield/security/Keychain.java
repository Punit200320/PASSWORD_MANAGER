package com.vaultshield.security;

import java.util.Optional;

/**
 * Abstraction over the operating system's credential store (Keychain /
 * Credential Manager / Secret Service). Used to persist sensitive material
 * (e.g. the wrapped DEK or a local unlock secret) outside the vault file,
 * protected by the OS user account, instead of on plaintext disk.
 */
public interface Keychain {

    /** Store {@code secret} under the given service/account. */
    void set(String service, String account, byte[] secret) throws Exception;

    /** Retrieve a stored secret, if present. */
    Optional<byte[]> get(String service, String account);

    /** Remove a stored secret. */
    void delete(String service, String account) throws Exception;

    /** True if this provider is usable in the current environment. */
    boolean isAvailable();
}

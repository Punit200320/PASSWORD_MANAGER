package com.vaultshield.security;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory keychain — for development and tests. NOT persistent.
 * Not a production store: it does not survive process restart and is not
 * protected by the OS. It exists so the rest of the app can run/test without
 * a real keychain, and to serve as the fallback when no OS store is present.
 */
public final class InMemoryKeychain implements Keychain {

    private final Map<String, byte[]> store = new ConcurrentHashMap<>();

    private static String key(String service, String account) {
        return service + "::" + account;
    }

    @Override
    public void set(String service, String account, byte[] secret) {
        store.put(key(service, account), secret.clone());
    }

    @Override
    public Optional<byte[]> get(String service, String account) {
        byte[] v = store.get(key(service, account));
        return v == null ? Optional.empty() : Optional.of(v.clone());
    }

    @Override
    public void delete(String service, String account) {
        store.remove(key(service, account));
    }

    @Override
    public boolean isAvailable() {
        return true;
    }
}

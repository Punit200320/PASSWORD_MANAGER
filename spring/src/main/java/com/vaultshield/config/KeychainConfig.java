package com.vaultshield.config;

import com.vaultshield.security.CommandLineKeychain;
import com.vaultshield.security.InMemoryKeychain;
import com.vaultshield.security.Keychain;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Provides the {@link Keychain} bean. Prefers the OS credential store
 * (Windows DPAPI / macOS Keychain / Linux Secret Service) so local secrets are
 * protected by the OS user account; falls back to the in-memory store for
 * environments without a usable OS keychain (e.g. headless CI).
 */
@Configuration
public class KeychainConfig {

    @Bean
    public Keychain keychain() {
        CommandLineKeychain os = new CommandLineKeychain();
        return os.isAvailable() ? os : new InMemoryKeychain();
    }
}

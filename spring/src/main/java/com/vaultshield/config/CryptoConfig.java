package com.vaultshield.config;

import com.vaultshield.crypto.Aead;
import com.vaultshield.crypto.AesGcm;
import com.vaultshield.crypto.Argon2Kdf;
import com.vaultshield.crypto.Kdf;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Provides the cryptographic primitives as injectable beans.
 * The security core depends on these interfaces — swap the provider here
 * (e.g. a FIPS-validated implementation) without touching service code.
 */
@Configuration
public class CryptoConfig {

    @Bean
    public Aead aead() {
        return AesGcm.INSTANCE;
    }

    @Bean
    public Kdf kdf() {
        return Argon2Kdf.INSTANCE;
    }
}

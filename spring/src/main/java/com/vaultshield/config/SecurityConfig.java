package com.vaultshield.config;

import com.vaultshield.security.UnlockRateLimiter;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;

/**
 * Framework-level protections:
 *  - Restrictive security headers (HSTS, nosniff, frame-deny, CSP).
 *  - CSRF protection (cookie-based token; SPA sends X-XSRF-TOKEN).
 *  - Stateless sessions (no server-side HTTP session).
 *  - Rate limiting on the unlock endpoint via a custom filter.
 *  - No open CORS (same-origin only — no CorsConfigurationSource is registered).
 */
@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            // CSRF: cookie-based token repository. The SPA must echo the raw token
            // back in the X-XSRF-TOKEN header. We use the plain (non-XOR) request
            // handler so the cookie holds the exact token value, which is what a
            // JavaScript SPA can read and echo (the default XOR handler masks it).
            .csrf(csrf -> csrf
                    .csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())
                    .csrfTokenRequestHandler(new CsrfTokenRequestAttributeHandler()))

            // No open CORS: the browser UI is served same-origin by this app,
            // and no CorsConfigurationSource is registered, so cross-origin
            // read/write is blocked by default.
            .cors(cors -> {})

            // Stateless: we manage our own in-memory vault sessions, so we do
            // not want container HTTP sessions.
            .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))

            .headers(headers -> headers
                // HSTS (only meaningful over TLS; harmless locally)
                .httpStrictTransportSecurity(hsts -> hsts.includeSubDomains(true).maxAgeInSeconds(31536000))
                // X-Content-Type-Options: nosniff
                .contentTypeOptions(contentType -> {})
                // X-Frame-Options: DENY
                .frameOptions(frame -> frame.deny())
                // Content-Security-Policy: restrict sources tightly
                .contentSecurityPolicy(csp -> csp.policyDirectives(
                    "default-src 'self'; script-src 'self' https://unpkg.com; "
                    + "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                    + "object-src 'none'; frame-ancestors 'none'; base-uri 'self'; "
                    + "form-action 'self'")))
            .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())

            // Our app does its own authentication via the X-Session header.
            // We still want framework security filters (CSRF, headers) applied,
            // so requests are permitted but protected by the filters above.
            .httpBasic(httpBasic -> httpBasic.disable())
            .formLogin(form -> form.disable())
            .logout(logout -> logout.disable());

        return http.build();
    }

    /** Rate limiter for the unlock endpoint (in-memory windowed). */
    @Bean
    public UnlockRateLimiter unlockRateLimiter(
            @Value("${vaultshield.rate-limit.max-attempts:5}") int maxAttempts,
            @Value("${vaultshield.rate-limit.window-ms:60000}") long windowMs) {
        return new UnlockRateLimiter(maxAttempts, windowMs);
    }
}

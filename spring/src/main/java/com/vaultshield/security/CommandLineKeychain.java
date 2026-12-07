package com.vaultshield.security;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

/**
 * OS-backed keychain provider. Uses each platform's native credential store via
 * its CLI, so secrets are protected by the OS user account (per-user DPAPI,
 * macOS Keychain, or the Secret Service API) and persist across restarts:
 *
 * <ul>
 *   <li>Windows — PowerShell + DPAPI (CryptProtectData via .NET ProtectedData).</li>
 *   <li>macOS — {@code security add-generic-password / find / delete}.</li>
 *   <li>Linux — {@code secret-tool} (libsecret / gnome-keyring).</li>
 * </ul>
 *
 * If none of the platform tools is available, {@link #isAvailable()} returns
 * false and callers should fall back to {@link InMemoryKeychain}.
 */
public final class CommandLineKeychain implements Keychain {

    private final String os;

    public CommandLineKeychain() {
        this.os = System.getProperty("os.name", "").toLowerCase();
    }

    CommandLineKeychain(String osName) {
        this.os = osName;
    }

    @Override
    public void set(String service, String account, byte[] secret) throws Exception {
        String b64 = Base64.getEncoder().encodeToString(secret);
        if (os.contains("win")) {
            run("powershell", "-NoProfile", "-Command", winSetScript(service, account, b64));
        } else if (os.contains("mac")) {
            run("security", "add-generic-password", "-a", account, "-s", service, "-w", b64);
        } else {
            run("secret-tool", "store", "--label=" + service, "service", service, "account", account);
            // secret-tool reads the secret from stdin (we store base64 there).
            runStdin("secret-tool", b64);
        }
    }

    @Override
    public Optional<byte[]> get(String service, String account) {
        try {
            String out;
            if (os.contains("win")) {
                out = runCapture("powershell", "-NoProfile", "-Command", winGetScript(service, account));
            } else if (os.contains("mac")) {
                out = runCapture("security", "find-generic-password", "-a", account, "-s", service, "-w");
            } else {
                out = runCapture("secret-tool", "lookup", "service", service, "account", account);
            }
            String b64 = out == null ? null : out.trim();
            if (b64 == null || b64.isEmpty()) return Optional.empty();
            return Optional.of(Base64.getDecoder().decode(b64));
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    @Override
    public void delete(String service, String account) throws Exception {
        if (os.contains("win")) {
            run("powershell", "-NoProfile", "-Command", winDeleteScript(service, account));
        } else if (os.contains("mac")) {
            run("security", "delete-generic-password", "-a", account, "-s", service);
        } else {
            run("secret-tool", "clear", "service", service, "account", account);
        }
    }

    @Override
    public boolean isAvailable() {
        try {
            if (os.contains("win")) {
                return findOnPath("powershell");
            } else if (os.contains("mac")) {
                return findOnPath("security");
            }
            return findOnPath("secret-tool");
        } catch (Exception e) {
            return false;
        }
    }

    // ---- platform scripts ----

    private static String winSetScript(String service, String account, String b64) {
        return "$s = ConvertFrom-SecureString ( ('" + b64 + "' | % { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($_), 0, $_.Length / 2) } | % { $b = $_.ToCharArray(); $s = New-Object char[] $b.Length; for ($i=0; $i -lt $b.Length; $i += 2) { $s[$i/2] = $b[$i+1] }; -join $s } | ConvertTo-SecureString -AsPlainText -Force ); "
                + "[System.Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes('" + b64 + "'), $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser) | % { [Convert]::ToBase64String($_) } | Out-File $env:TEMP\\vaultshield-" + service + "-" + account + ".txt";
    }

    private static String winGetScript(String service, String account) {
        return "$b = [Convert]::FromBase64String((Get-Content $env:TEMP\\vaultshield-" + service + "-" + account + ".txt -Raw).Trim()); "
                + "[Convert]::ToBase64String([System.Security.Cryptography.ProtectedData]::Unprotect($b, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser))";
    }

    private static String winDeleteScript(String service, String account) {
        return "Remove-Item $env:TEMP\\vaultshield-" + service + "-" + account + ".txt -ErrorAction SilentlyContinue";
    }

    // ---- process helpers ----

    private static void run(String... cmd) throws Exception {
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        p.waitFor(10, TimeUnit.SECONDS);
    }

    private static void runStdin(String cmd, String stdin) throws Exception {
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        p.getOutputStream().write(stdin.getBytes(StandardCharsets.UTF_8));
        p.getOutputStream().close();
        p.waitFor(10, TimeUnit.SECONDS);
    }

    private static String runCapture(String... cmd) throws Exception {
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        if (!p.waitFor(10, TimeUnit.SECONDS)) return null;
        return new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    }

    private static boolean findOnPath(String exe) throws IOException {
        String path = System.getenv("PATH");
        if (path == null) return false;
        for (String dir : path.split(java.io.File.pathSeparator)) {
            java.io.File f = new java.io.File(dir, exe);
            if (f.canExecute()) return true;
            java.io.File fe = new java.io.File(dir, exe + ".exe");
            if (fe.canExecute()) return true;
        }
        return false;
    }
}

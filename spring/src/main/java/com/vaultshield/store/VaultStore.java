package com.vaultshield.store;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vaultshield.model.VaultFile;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

/**
 * JSON file persistence with atomic writes (temp file + rename).
 * Prevents torn/corrupt vaults if the process dies mid-write.
 */
@Component
public class VaultStore {

    private final ObjectMapper mapper = new ObjectMapper();

    /** Write vault atomically to {@code path}. */
    public void write(VaultFile file, Path path) throws IOException {
        Files.createDirectories(path.toAbsolutePath().getParent());
        String json = mapper.writerWithDefaultPrettyPrinter().writeValueAsString(file);
        Path tmp = path.resolveSibling(path.getFileName() + ".tmp-" + ProcessHandle.current().pid());
        Files.writeString(tmp, json);
        try {
            Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            // fall back to non-atomic move
            Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    public VaultFile read(Path path) throws IOException {
        String json = Files.readString(path);
        VaultFile file = mapper.readValue(json, VaultFile.class);
        if (file.getMeta() == null || file.getKdf() == null || file.getWrappedDek() == null
                || file.getEntries() == null) {
            throw new IOException("invalid vault structure");
        }
        return file;
    }

    public boolean exists(Path path) {
        return Files.exists(path);
    }
}

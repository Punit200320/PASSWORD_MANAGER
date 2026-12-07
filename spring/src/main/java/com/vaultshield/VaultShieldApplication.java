package com.vaultshield;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class VaultShieldApplication {
    public static void main(String[] args) {
        SpringApplication.run(VaultShieldApplication.class, args);
    }
}

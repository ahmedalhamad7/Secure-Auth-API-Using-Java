package com.ahmedalhamad7.secureauth;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class SecureAuthApplication {
    public static void main(String[] args) {
        SpringApplication.run(SecureAuthApplication.class, args);
    }
}

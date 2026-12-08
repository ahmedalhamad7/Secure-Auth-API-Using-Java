package com.ahmedalhamad7.secureauth.security;

import jakarta.validation.constraints.*;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "app.jwt")
public record JwtProperties(@NotBlank String secretBase64, @NotBlank String issuer,
                            @NotBlank String audience, @Min(60) @Max(3600) long ttlSeconds) {
    // Avoid accidental disclosure through a generated record toString().
    @Override public String toString() { return "JwtProperties[secretBase64=REDACTED]"; }
}

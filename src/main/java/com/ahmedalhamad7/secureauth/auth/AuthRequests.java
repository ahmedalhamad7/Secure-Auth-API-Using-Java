package com.ahmedalhamad7.secureauth.auth;

import jakarta.validation.constraints.*;

public final class AuthRequests {
    private AuthRequests() { }
    public record Register(@NotBlank @Email @Size(max = 254) String email,
                           @NotBlank @Size(min = 12, max = 72) String password) {
        @Override public String toString() { return "Register[REDACTED]"; }
    }
    public record Login(@NotBlank @Email @Size(max = 254) String email,
                        @NotBlank @Size(max = 72) String password) {
        @Override public String toString() { return "Login[REDACTED]"; }
    }
}

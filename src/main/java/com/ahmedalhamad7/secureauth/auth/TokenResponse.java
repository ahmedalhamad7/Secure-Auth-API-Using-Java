package com.ahmedalhamad7.secureauth.auth;

public record TokenResponse(String accessToken, String tokenType, long expiresIn) {
    @Override public String toString() { return "TokenResponse[REDACTED]"; }
}

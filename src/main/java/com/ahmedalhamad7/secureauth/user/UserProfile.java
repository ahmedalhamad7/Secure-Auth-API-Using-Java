package com.ahmedalhamad7.secureauth.user;

import java.time.Instant;
import java.util.UUID;

// Never return the persistence entity or its password hash to the client.
public record UserProfile(UUID id, String email, Role role, Instant createdAt) {
    public static UserProfile from(AppUser user) {
        return new UserProfile(user.getId(), user.getEmail(), user.getRole(), user.getCreatedAt());
    }
}

package com.ahmedalhamad7.secureauth.security;

import com.ahmedalhamad7.secureauth.user.AppUser;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.stereotype.Service;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Service
public class JwtService {
    private final JwtEncoder encoder;
    private final JwtProperties properties;
    public JwtService(JwtEncoder encoder, JwtProperties properties) {
        this.encoder = encoder;
        this.properties = properties;
    }
    public String issue(AppUser user) {
        Instant now = Instant.now();
        var claims = JwtClaimsSet.builder()
            .issuer(properties.issuer()).audience(List.of(properties.audience()))
            .subject(user.getId().toString()).issuedAt(now)
            .expiresAt(now.plusSeconds(properties.ttlSeconds())).id(UUID.randomUUID().toString())
            .claim("role", user.getRole().name()).build();
        var header = JwsHeader.with(MacAlgorithm.HS256).type("JWT").build();
        return encoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
    }
    public long ttlSeconds() { return properties.ttlSeconds(); }
}

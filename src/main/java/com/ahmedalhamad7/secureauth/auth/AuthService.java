package com.ahmedalhamad7.secureauth.auth;

import com.ahmedalhamad7.secureauth.security.JwtService;
import com.ahmedalhamad7.secureauth.user.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.*;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

@Service
public class AuthService {
    private static final Logger log = LoggerFactory.getLogger(AuthService.class);
    private final UserRepository users;
    private final PasswordEncoder encoder;
    private final AuthenticationManager authenticationManager;
    private final JwtService tokens;

    public AuthService(UserRepository users, PasswordEncoder encoder,
                       AuthenticationManager authenticationManager, JwtService tokens) {
        this.users = users;
        this.encoder = encoder;
        this.authenticationManager = authenticationManager;
        this.tokens = tokens;
    }

    public UserProfile register(AuthRequests.Register request) {
        checkPasswordBytes(request.password());
        String email = request.email().toLowerCase(Locale.ROOT);
        if (users.existsByEmail(email)) throw duplicate();
        // Role is chosen by the server, not the request.
        AppUser user = new AppUser(email, encoder.encode(request.password()), Role.USER);
        try { user = users.saveAndFlush(user); }
        catch (DataIntegrityViolationException e) { throw duplicate(); }
        log.info("auth.registration.success user_id={}", user.getId());
        return UserProfile.from(user);
    }

    public TokenResponse login(AuthRequests.Login request) {
        checkPasswordBytes(request.password());
        String email = request.email().toLowerCase(Locale.ROOT);
        try {
            authenticationManager.authenticate(UsernamePasswordAuthenticationToken.unauthenticated(email, request.password()));
        } catch (AuthenticationException e) {
            log.warn("auth.login.failure");
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid credentials");
        }
        AppUser user = users.findByEmail(email)
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid credentials"));
        String token = tokens.issue(user);
        log.info("auth.login.success user_id={}", user.getId());
        return new TokenResponse(token, "Bearer", tokens.ttlSeconds());
    }

    private static void checkPasswordBytes(String password) {
        if (password.getBytes(StandardCharsets.UTF_8).length > 72) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Password exceeds 72 UTF-8 bytes");
        }
    }

    private static ResponseStatusException duplicate() {
        return new ResponseStatusException(HttpStatus.CONFLICT, "Account already exists");
    }
}

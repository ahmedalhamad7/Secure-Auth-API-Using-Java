package com.ahmedalhamad7.secureauth.admin;

import com.ahmedalhamad7.secureauth.user.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import com.ahmedalhamad7.secureauth.user.Role;
import org.springframework.security.crypto.password.PasswordEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

@Configuration
@ConditionalOnProperty(name = "app.admin.bootstrap-enabled", havingValue = "true")
public class AdminBootstrap {
    private static final Logger log = LoggerFactory.getLogger(AdminBootstrap.class);
    @Bean
    ApplicationRunner bootstrapAdmin(UserRepository users, PasswordEncoder encoder,
            @Value("${app.admin.email}") String email, @Value("${app.admin.password}") String password) {
        return args -> {
            if (!email.matches("[^\\s@]+@[^\\s@]+\\.[^\\s@]+") || email.length() > 254
                || password.isBlank() || password.length() < 12 || password.getBytes(StandardCharsets.UTF_8).length > 72) {
                throw new IllegalStateException("Invalid admin bootstrap credentials");
            }
            String normalized = email.toLowerCase(Locale.ROOT);
            var existing = users.findByEmail(normalized);
            if (existing.isPresent()) {
                if (existing.get().getRole() != Role.ADMIN) throw new IllegalStateException("Refusing to elevate an existing user");
                log.info("auth.admin.bootstrap.already_exists");
                return;
            }
            var admin = users.saveAndFlush(new AppUser(normalized, encoder.encode(password), Role.ADMIN));
            log.info("auth.admin.bootstrap.success user_id={}", admin.getId());
        };
    }
}

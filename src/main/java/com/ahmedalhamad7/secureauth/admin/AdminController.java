package com.ahmedalhamad7.secureauth.admin;

import org.springframework.web.bind.annotation.*;
import java.util.Map;

@RestController
@RequestMapping("/api/admin")
public class AdminController {
    @GetMapping("/status")
    public Map<String, String> status() {
        return Map.of("status", "ok", "access", "ADMIN");
    }
}

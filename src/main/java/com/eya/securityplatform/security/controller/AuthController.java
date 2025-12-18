/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package com.eya.securityplatform.security.controller;

import com.eya.securityplatform.security.dto.AuthRequest;
import com.eya.securityplatform.security.dto.AuthResponse;
import com.eya.securityplatform.security.dto.UserInfo;
import com.eya.securityplatform.security.serviceImpl.LoggingServiceFactory;
import com.eya.securityplatform.security.servive.LoggingService;
import com.eya.securityplatform.security.servive.TokenService;
import com.eya.securityplatform.security.servive.UserService;
import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
/**
 *
 * @author aya
 */
@RestController
@RequestMapping("/api/auth")
@CrossOrigin(origins = "*", maxAge = 3600)
public class AuthController {
    private final LoggingService log = LoggingServiceFactory.getLogger(AuthController.class);
    
    private final UserService userService;
    private final TokenService tokenService;

    public AuthController(@Qualifier("localUserService") UserService userService,
                         TokenService tokenService) {
        this.userService = userService;
        this.tokenService = tokenService;
    }

    /**
     * Login endpoint
     * 
     * POST /api/auth/login
     * Body: {"username":"admin","password":"admin123"}
     * 
     * Returns: JWT tokens + user info
     */
    @PostMapping("/login")
    public ResponseEntity<?> login(@Valid @RequestBody AuthRequest authRequest) {
        log.info("Login attempt for user: {}", authRequest.getUsername());
        
        try {
            // Authenticate user
            AuthResponse response = userService.authenticate(authRequest);
            
            log.info("Login successful for user: {}", authRequest.getUsername());
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            log.error("Login failed for user: {} - {}", authRequest.getUsername(), e.getMessage());
            
            Map<String, String> error = new HashMap<>();
            error.put("error", "Invalid credentials");
            error.put("message", e.getMessage());
            
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(error);
        }
    }

    /**
     * Register endpoint
     * 
     * POST /api/auth/register
     * Body: {
     *   "username":"newuser",
     *   "email":"user@example.com",
     *   "password":"password123"
     * }
     * 
     * Returns: Created user info
     */
    @PostMapping("/register")
    public ResponseEntity<?> register(@Valid @RequestBody RegisterRequest request) {
        log.info("Registration attempt for username: {}", request.getUsername());
        
        try {
            // Register user
            UserInfo userInfo = userService.registerUser(
                request.getUsername(),
                request.getEmail(),
                request.getPassword(),
                request.getRoles() != null ? request.getRoles() : List.of("ROLE_USER")
            );
            
            log.info("Registration successful for user: {}", request.getUsername());
            
            return ResponseEntity.status(HttpStatus.CREATED).body(userInfo);
            
        } catch (IllegalArgumentException e) {
            log.warn("Registration failed: {}", e.getMessage());
            
            Map<String, String> error = new HashMap<>();
            error.put("error", "Registration failed");
            error.put("message", e.getMessage());
            
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(error);
            
        } catch (Exception e) {
            log.error("Registration error: {}", e.getMessage(), e);
            
            Map<String, String> error = new HashMap<>();
            error.put("error", "Registration failed");
            error.put("message", "An error occurred during registration");
            
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(error);
        }
    }

    /**
     * Refresh token endpoint
     * 
     * POST /api/auth/refresh
     * Body: {"refreshToken":"eyJhbGci..."}
     * 
     * Returns: New access token
     */
    @PostMapping("/refresh")
    public ResponseEntity<?> refreshToken(@RequestBody RefreshTokenRequest request) {
        log.info("Token refresh request");
        
        try {
            // Refresh access token
            String newAccessToken = tokenService.refreshAccessToken(request.getRefreshToken());
            
            Map<String, String> response = new HashMap<>();
            response.put("accessToken", newAccessToken);
            response.put("tokenType", "Bearer");
            
            log.info("Token refresh successful");
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            log.error("Token refresh failed: {}", e.getMessage());
            
            Map<String, String> error = new HashMap<>();
            error.put("error", "Invalid refresh token");
            error.put("message", e.getMessage());
            
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(error);
        }
    }

    /**
     * Logout endpoint
     * 
     * POST /api/auth/logout
     * Header: Authorization: Bearer <accessToken>
     * 
     * Revokes the access token (adds to blacklist)
     */
    @PostMapping("/logout")
    public ResponseEntity<?> logout(@RequestHeader("Authorization") String authHeader) {
        log.info("Logout request");
        
        try {
            // Extract token from header
            String token = authHeader.replace("Bearer ", "");
            
            // Revoke token
            tokenService.revokeToken(token);
            
            log.info("Logout successful");
            
            Map<String, String> response = new HashMap<>();
            response.put("message", "Logged out successfully");
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            log.error("Logout error: {}", e.getMessage());
            
            Map<String, String> error = new HashMap<>();
            error.put("error", "Logout failed");
            error.put("message", e.getMessage());
            
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(error);
        }
    }

    /**
     * Validate token endpoint (check if token is still valid)
     * 
     * POST /api/auth/validate
     * Body: {"token":"eyJhbGci..."}
     * 
     * Returns: {"valid":true/false}
     */
    @PostMapping("/validate")
    public ResponseEntity<?> validateToken(@RequestBody ValidateTokenRequest request) {
        try {
            boolean isValid = tokenService.validateToken(request.getToken());
            
            Map<String, Object> response = new HashMap<>();
            response.put("valid", isValid);
            
            if (isValid) {
                String username = tokenService.extractUsername(request.getToken());
                response.put("username", username);
            }
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            Map<String, Object> response = new HashMap<>();
            response.put("valid", false);
            return ResponseEntity.ok(response);
        }
    }

    // ============================================================
    // REQUEST DTOs (Inner Classes)
    // ============================================================
    
    public static class RegisterRequest {
        private String username;
        private String email;
        private String password;
        private List<String> roles;

        // Getters and Setters
        public String getUsername() { return username; }
        public void setUsername(String username) { this.username = username; }
        
        public String getEmail() { return email; }
        public void setEmail(String email) { this.email = email; }
        
        public String getPassword() { return password; }
        public void setPassword(String password) { this.password = password; }
        
        public List<String> getRoles() { return roles; }
        public void setRoles(List<String> roles) { this.roles = roles; }
    }

    public static class RefreshTokenRequest {
        private String refreshToken;

        public String getRefreshToken() { return refreshToken; }
        public void setRefreshToken(String refreshToken) { this.refreshToken = refreshToken; }
    }

    public static class ValidateTokenRequest {
        private String token;

        public String getToken() { return token; }
        public void setToken(String token) { this.token = token; }
    }
}

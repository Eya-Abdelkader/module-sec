/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package com.eya.securityplatform.security.controller;

import com.eya.securityplatform.security.Util.SecurityContextUtil;
import com.eya.securityplatform.security.dto.UserInfo;
import com.eya.securityplatform.security.serviceImpl.LoggingServiceFactory;
import com.eya.securityplatform.security.servive.LoggingService;
import com.eya.securityplatform.security.servive.UserService;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * UserController - User Management REST API
 * 
 * Provides endpoints for:
 * - Get/Update user profile (authenticated users)
 * - List/Manage users (admins only)
 * - Change password
 * - Search users
 */
@RestController
@RequestMapping("/api")
@CrossOrigin(origins = "*", maxAge = 3600)
/**
 *
 * @author aya
 */
public class UserController {
   private final LoggingService log = LoggingServiceFactory.getLogger(UserController.class);
    
    private final UserService userService;

    public UserController(@Qualifier("localUserService") UserService userService) {
        this.userService = userService;
    }

    // ============================================================
    // USER PROFILE ENDPOINTS (Authenticated Users)
    // ============================================================

    /**
     * Get current user profile
     * 
     * GET /api/user/profile
     * Header: Authorization: Bearer <token>
     * 
     * Returns: Current user info
     */
    @GetMapping("/user/profile")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<?> getProfile() {
        try {
            String username = SecurityContextUtil.getCurrentUsername()
                .orElseThrow(() -> new RuntimeException("User not authenticated"));
            
            log.info("Fetching profile for user: {}", username);
            
            UserInfo userInfo = userService.getUserByUsername(username)
                .orElseThrow(() -> new RuntimeException("User not found"));
            
            return ResponseEntity.ok(userInfo);
            
        } catch (Exception e) {
            log.error("Error fetching profile: {}", e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(Map.of("error", e.getMessage()));
        }
    }

    /**
     * Update current user profile
     * 
     * PUT /api/user/profile
     * Body: {"firstName":"John","lastName":"Doe","email":"john@example.com"}
     * 
     * Returns: Updated user info
     */
    @PutMapping("/user/profile")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<?> updateProfile(@RequestBody UserInfo userInfo) {
        try {
            String username = SecurityContextUtil.getCurrentUsername()
                .orElseThrow(() -> new RuntimeException("User not authenticated"));
            
            log.info("Updating profile for user: {}", username);
            
            // Get current user
            UserInfo currentUser = userService.getUserByUsername(username)
                .orElseThrow(() -> new RuntimeException("User not found"));
            
            // Update user
            UserInfo updatedUser = userService.updateUser(currentUser.getId(), userInfo);
            
            log.info("Profile updated for user: {}", username);
            
            return ResponseEntity.ok(updatedUser);
            
        } catch (Exception e) {
            log.error("Error updating profile: {}", e.getMessage());
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(Map.of("error", e.getMessage()));
        }
    }

    /**
     * Change password
     * 
     * PUT /api/user/password
     * Body: {"oldPassword":"current","newPassword":"new"}
     * 
     * Returns: Success message
     */
    @PutMapping("/user/password")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<?> changePassword(@RequestBody ChangePasswordRequest request) {
        try {
            String username = SecurityContextUtil.getCurrentUsername()
                .orElseThrow(() -> new RuntimeException("User not authenticated"));
            
            log.info("Password change request for user: {}", username);
            
            UserInfo userInfo = userService.getUserByUsername(username)
                .orElseThrow(() -> new RuntimeException("User not found"));
            
            boolean success = userService.changePassword(
                userInfo.getId(),
                request.getOldPassword(),
                request.getNewPassword()
            );
            
            if (success) {
                log.info("Password changed successfully for user: {}", username);
                return ResponseEntity.ok(Map.of("message", "Password changed successfully"));
            } else {
                return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body(Map.of("error", "Invalid old password"));
            }
            
        } catch (Exception e) {
            log.error("Error changing password: {}", e.getMessage());
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(Map.of("error", e.getMessage()));
        }
    }

    // ============================================================
    // ADMIN ENDPOINTS (Admin Only)
    // ============================================================

    /**
     * List all users (paginated)
     * 
     * GET /api/admin/users?page=0&size=20
     * 
     * Returns: List of users
     */
    @GetMapping("/admin/users")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<?> getAllUsers(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        try {
            log.info("Fetching all users (page: {}, size: {})", page, size);
            
            List<UserInfo> users = userService.getAllUsers(page, size);
            
            Map<String, Object> response = new HashMap<>();
            response.put("users", users);
            response.put("page", page);
            response.put("size", size);
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            log.error("Error fetching users: {}", e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(Map.of("error", e.getMessage()));
        }
    }

    /**
     * Get user by ID
     * 
     * GET /api/admin/users/{id}
     * 
     * Returns: User info
     */
    @GetMapping("/admin/users/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<?> getUserById(@PathVariable String id) {
        try {
            log.info("Fetching user by ID: {}", id);
            
            UserInfo userInfo = userService.getUserById(id)
                .orElseThrow(() -> new RuntimeException("User not found"));
            
            return ResponseEntity.ok(userInfo);
            
        } catch (Exception e) {
            log.error("Error fetching user: {}", e.getMessage());
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .body(Map.of("error", "User not found"));
        }
    }

    /**
     * Update user (admin)
     * 
     * PUT /api/admin/users/{id}
     * Body: {user info}
     * 
     * Returns: Updated user
     */
    @PutMapping("/admin/users/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<?> updateUser(@PathVariable String id, @RequestBody UserInfo userInfo) {
        try {
            log.info("Admin updating user: {}", id);
            
            UserInfo updatedUser = userService.updateUser(id, userInfo);
            
            log.info("User updated: {}", id);
            
            return ResponseEntity.ok(updatedUser);
            
        } catch (Exception e) {
            log.error("Error updating user: {}", e.getMessage());
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(Map.of("error", e.getMessage()));
        }
    }

    /**
     * Delete user
     * 
     * DELETE /api/admin/users/{id}
     * 
     * Returns: Success message
     */
    @DeleteMapping("/admin/users/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<?> deleteUser(@PathVariable String id) {
        try {
            log.info("Admin deleting user: {}", id);
            
            boolean deleted = userService.deleteUser(id);
            
            if (deleted) {
                log.info("User deleted: {}", id);
                return ResponseEntity.ok(Map.of("message", "User deleted successfully"));
            } else {
                return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(Map.of("error", "User not found"));
            }
            
        } catch (Exception e) {
            log.error("Error deleting user: {}", e.getMessage());
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(Map.of("error", e.getMessage()));
        }
    }

    /**
     * Search users
     * 
     * GET /api/admin/users/search?keyword=john&page=0&size=20
     * 
     * Returns: Matching users
     */
    @GetMapping("/admin/users/search")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<?> searchUsers(
            @RequestParam String keyword,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        try {
            log.info("Searching users with keyword: {}", keyword);
            
            List<UserInfo> users = userService.searchUsers(keyword, page, size);
            
            Map<String, Object> response = new HashMap<>();
            response.put("users", users);
            response.put("keyword", keyword);
            response.put("page", page);
            response.put("size", size);
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            log.error("Error searching users: {}", e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(Map.of("error", e.getMessage()));
        }
    }

    /**
     * Enable/Disable user
     * 
     * PUT /api/admin/users/{id}/status
     * Body: {"enabled":true/false}
     * 
     * Returns: Success message
     */
    @PutMapping("/admin/users/{id}/status")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<?> setUserStatus(
            @PathVariable String id,
            @RequestBody Map<String, Boolean> request) {
        try {
            boolean enabled = request.getOrDefault("enabled", true);
            
            log.info("Admin setting user {} status to: {}", id, enabled);
            
            userService.setUserEnabled(id, enabled);
            
            log.info("User status updated: {}", id);
            
            return ResponseEntity.ok(Map.of(
                "message", "User status updated",
                "enabled", enabled
            ));
            
        } catch (Exception e) {
            log.error("Error updating user status: {}", e.getMessage());
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(Map.of("error", e.getMessage()));
        }
    }

    /**
     * Assign role to user
     * 
     * POST /api/admin/users/{id}/roles
     * Body: {"role":"ANALYST"}
     * 
     * Returns: Success message
     */
    @PostMapping("/admin/users/{id}/roles")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<?> assignRole(
            @PathVariable String id,
            @RequestBody Map<String, String> request) {
        try {
            String role = request.get("role");
            
            log.info("Admin assigning role {} to user: {}", role, id);
            
            userService.assignRole(id, role);
            
            log.info("Role assigned: {} to user: {}", role, id);
            
            return ResponseEntity.ok(Map.of("message", "Role assigned successfully"));
            
        } catch (Exception e) {
            log.error("Error assigning role: {}", e.getMessage());
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(Map.of("error", e.getMessage()));
        }
    }

    /**
     * Remove role from user
     * 
     * DELETE /api/admin/users/{id}/roles/{role}
     * 
     * Returns: Success message
     */
    @DeleteMapping("/admin/users/{id}/roles/{role}")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<?> removeRole(
            @PathVariable String id,
            @PathVariable String role) {
        try {
            log.info("Admin removing role {} from user: {}", role, id);
            
            userService.removeRole(id, role);
            
            log.info("Role removed: {} from user: {}", role, id);
            
            return ResponseEntity.ok(Map.of("message", "Role removed successfully"));
            
        } catch (Exception e) {
            log.error("Error removing role: {}", e.getMessage());
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(Map.of("error", e.getMessage()));
        }
    }

    // ============================================================
    // REQUEST DTOs
    // ============================================================
    
    public static class ChangePasswordRequest {
        private String oldPassword;
        private String newPassword;

        public String getOldPassword() { return oldPassword; }
        public void setOldPassword(String oldPassword) { this.oldPassword = oldPassword; }
        
        public String getNewPassword() { return newPassword; }
        public void setNewPassword(String newPassword) { this.newPassword = newPassword; }
    }   
}

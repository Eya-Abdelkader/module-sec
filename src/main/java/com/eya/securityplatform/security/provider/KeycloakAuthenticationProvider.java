/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package com.eya.securityplatform.security.provider;

import com.eya.securityplatform.security.config.SecurityProperties;
import com.eya.securityplatform.security.serviceImpl.LoggingServiceFactory;
import com.eya.securityplatform.security.servive.LoggingService;
import org.springframework.http.*;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestTemplate;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
/**
 *
 * @author aya
 */
@Component

public class KeycloakAuthenticationProvider implements AuthenticationProvider {
   private final RestTemplate restTemplate;
    private final SecurityProperties securityProperties;
    
   public KeycloakAuthenticationProvider( RestTemplate restTemplate, SecurityProperties securityProperties){
       this.restTemplate=restTemplate;
       this.securityProperties=securityProperties;
   
   }
          private final LoggingService logger = LoggingServiceFactory.getLogger(KeycloakAuthenticationProvider.class);

    /**
     * Authenticate user via Keycloak
     * 
     * @param authentication Contains username and password
     * @return Authenticated token with Keycloak JWT and roles
     * @throws AuthenticationException if authentication fails
     */
    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        logger.debug("Attempting Keycloak authentication for user: {}", authentication.getName());
        
        String username = authentication.getName();
        String password = (String) authentication.getCredentials();
        
        try {
            // Build Keycloak token endpoint URL
            String tokenUrl = buildKeycloakTokenUrl();
            
            // Prepare OAuth2 password grant request
            MultiValueMap<String, String> requestBody = new LinkedMultiValueMap<>();
            requestBody.add("grant_type", "password");
            requestBody.add("client_id", securityProperties.getKeycloak().getClientId());
            requestBody.add("client_secret", securityProperties.getKeycloak().getClientSecret());
            requestBody.add("username", username);
            requestBody.add("password", password);
            
            // Set headers
            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
            
            HttpEntity<MultiValueMap<String, String>> entity = new HttpEntity<>(requestBody, headers);
            
            // Call Keycloak token endpoint
            logger.debug("Calling Keycloak token endpoint: {}", tokenUrl);
            ResponseEntity<Map> response = restTemplate.exchange(
                    tokenUrl,
                    HttpMethod.POST,
                    entity,
                    Map.class
            );
            
            Map<String, Object> tokenResponse = response.getBody();
            
            if (tokenResponse == null) {
                throw new BadCredentialsException("Empty response from Keycloak");
            }
            
            // Extract tokens
            String accessToken = (String) tokenResponse.get("access_token");
            String refreshToken = (String) tokenResponse.get("refresh_token");
            
            logger.debug("Keycloak authentication successful, extracting roles");
            
            // Extract roles from token
            List<SimpleGrantedAuthority> authorities = extractRolesFromToken(accessToken);
            
            // Create authenticated token
            // Store access token as credentials for later use
            UsernamePasswordAuthenticationToken authenticatedToken = 
                    new UsernamePasswordAuthenticationToken(
                            username,
                            accessToken,  // Store Keycloak access token
                            authorities
                    );
            
            // Add additional details (refresh token, etc.)
            authenticatedToken.setDetails(Map.of(
                    "accessToken", accessToken,
                    "refreshToken", refreshToken,
                    "tokenType", "Bearer"
            ));
            
            logger.info("Keycloak authentication successful for user: {} with roles: {}", 
                    username, authorities);
            
            return authenticatedToken;
            
        } catch (HttpClientErrorException.Unauthorized e) {
            logger.warn("Keycloak authentication failed: Invalid credentials for user {}", username);
            throw new BadCredentialsException("Invalid username or password");
            
        } catch (HttpClientErrorException e) {
            logger.error("Keycloak HTTP error: {} - {}", e.getStatusCode(), e.getMessage());
            throw new BadCredentialsException("Keycloak authentication service error: " + e.getMessage());
            
        } catch (AuthenticationException e) {
            throw e;
            
        } catch (Exception e) {
            logger.error("Unexpected error during Keycloak authentication: {}", e.getMessage(), e);
            throw new BadCredentialsException("Authentication failed", e);
        }
    }

    /**
     * This provider supports UsernamePasswordAuthenticationToken
     * (standard username + password authentication)
     */
    @Override
    public boolean supports(Class<?> authentication) {
        return UsernamePasswordAuthenticationToken.class.isAssignableFrom(authentication);
    }

    /**
     * Build Keycloak token endpoint URL
     */
    private String buildKeycloakTokenUrl() {
        return String.format("%s/realms/%s/protocol/openid-connect/token",
                securityProperties.getKeycloak().getServerUrl(),
                securityProperties.getKeycloak().getRealm()
        );
    }

    /**
     * Extract roles from Keycloak JWT token
     * 
     * Keycloak stores roles in different places:
     * - realm_access.roles (realm-level roles)
     * - resource_access.<client>.roles (client-level roles)
     */
    @SuppressWarnings("unchecked")
    private List<SimpleGrantedAuthority> extractRolesFromToken(String accessToken) {
        List<SimpleGrantedAuthority> authorities = new ArrayList<>();
        
        try {
            // Parse JWT token (simplified - in production use proper JWT parser)
            // For now, call Keycloak userinfo endpoint to get roles
            String userInfoUrl = buildKeycloakUserInfoUrl();
            
            HttpHeaders headers = new HttpHeaders();
            headers.setBearerAuth(accessToken);
            HttpEntity<Void> entity = new HttpEntity<>(headers);
            
            ResponseEntity<Map> userInfoResponse = restTemplate.exchange(
                    userInfoUrl,
                    HttpMethod.GET,
                    entity,
                    Map.class
            );
            
            Map<String, Object> userInfo = userInfoResponse.getBody();
            
            if (userInfo != null) {
                // Extract realm roles
                Object realmAccess = userInfo.get("realm_access");
                if (realmAccess instanceof Map) {
                    Object roles = ((Map<?, ?>) realmAccess).get("roles");
                    if (roles instanceof List) {
                        List<String> roleList = (List<String>) roles;
                        authorities.addAll(roleList.stream()
                                .map(role -> new SimpleGrantedAuthority("ROLE_" + role.toUpperCase()))
                                .collect(Collectors.toList()));
                    }
                }
                
                // Extract resource/client roles
                Object resourceAccess = userInfo.get("resource_access");
                if (resourceAccess instanceof Map) {
                    Map<String, Object> resources = (Map<String, Object>) resourceAccess;
                    String clientId = securityProperties.getKeycloak().getClientId();
                    
                    Object clientAccess = resources.get(clientId);
                    if (clientAccess instanceof Map) {
                        Object clientRoles = ((Map<?, ?>) clientAccess).get("roles");
                        if (clientRoles instanceof List) {
                            List<String> roleList = (List<String>) clientRoles;
                            authorities.addAll(roleList.stream()
                                    .map(role -> new SimpleGrantedAuthority("ROLE_" + role.toUpperCase()))
                                    .collect(Collectors.toList()));
                        }
                    }
                }
            }
            
            // If no roles found, add default USER role
            if (authorities.isEmpty()) {
                logger.warn("No roles found in Keycloak token, assigning default USER role");
                authorities.add(new SimpleGrantedAuthority("ROLE_USER"));
            }
            
        } catch (Exception e) {
            logger.error("Failed to extract roles from Keycloak token: {}", e.getMessage(), e);
            // Assign default role if extraction fails
            authorities.add(new SimpleGrantedAuthority("ROLE_USER"));
        }
        
        return authorities;
    }

    /**
     * Build Keycloak userinfo endpoint URL
     */
    private String buildKeycloakUserInfoUrl() {
        return String.format("%s/realms/%s/protocol/openid-connect/userinfo",
                securityProperties.getKeycloak().getServerUrl(),
                securityProperties.getKeycloak().getRealm()
        );
    }   
}

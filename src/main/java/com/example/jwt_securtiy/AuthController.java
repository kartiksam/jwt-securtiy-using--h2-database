

package com.example.jwt_securtiy;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.provisioning.UserDetailsManager;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    @Autowired
    private AuthenticationManager authenticationManager;

    @Autowired
    private UserDetailsManager userDetailsManager;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JwtUtils jwtUtils;

    //  Register new user
    @PostMapping("/register")
    public ResponseEntity<?> registerUser(@RequestBody Map<String, String> body) {
        String username = body.get("username");
        String password = passwordEncoder.encode(body.get("password"));

        if (userDetailsManager.userExists(username)) {
            return ResponseEntity.badRequest().body("Username already exists");
        }

        userDetailsManager.createUser(User.withUsername(username)
                .password(password)
                .roles("USER")
                .build());

        return ResponseEntity.ok("User registered successfully");
    }

    // Login endpoint
    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody Map<String, String> body) {
        String username = body.get("username");
        String password = body.get("password");

        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(username, password));
        User userDetails = (User) authentication.getPrincipal();
        String token = jwtUtils.generateTokenFromUsername(userDetails);

        SecurityContextHolder.getContext().setAuthentication(authentication);



        Map<String, Object> response = new HashMap<>();
        response.put("token", token);
        response.put("type", "Bearer");
        response.put("username", username);

        return ResponseEntity.ok(response);
    }





        //  This API will check if the passed JWT token is valid or not
        @GetMapping("/validate")
        public ResponseEntity<?> validateToken(@RequestHeader("Authorization") String authHeader) {

            // Expecting header in the form: "Bearer <token>"
            if (authHeader == null || !authHeader.startsWith("Bearer ")) {
                return ResponseEntity.badRequest().body(" Missing or invalid Authorization header");
            }

            String token = authHeader.substring(7); // remove "Bearer "

            // Extract username from token
            String username = jwtUtils.getUserNameFromJwtToken(token);

            // Validate token
            boolean isValid = jwtUtils.validateJwtToken(token);

            if (isValid) {
                // You can add more logic here like fetching user info, roles, etc.
                return ResponseEntity.ok(" Token is valid for user: " + username);
            } else {
                return ResponseEntity.status(401).body(" Invalid or expired token");
            }
        }
    }



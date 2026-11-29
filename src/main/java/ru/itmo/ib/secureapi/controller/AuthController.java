package ru.itmo.ib.secureapi.controller;

import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.HtmlUtils;
import ru.itmo.ib.secureapi.dto.ApiErrorResponse;
import ru.itmo.ib.secureapi.dto.LoginRequest;
import ru.itmo.ib.secureapi.dto.LoginResponse;
import ru.itmo.ib.secureapi.model.User;
import ru.itmo.ib.secureapi.repository.UserRepository;
import ru.itmo.ib.secureapi.security.JwtService;

import java.time.Instant;
import java.util.Optional;

@RestController
@RequestMapping("/auth")
public class AuthController {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;

    public AuthController(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            JwtService jwtService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@Valid @RequestBody LoginRequest request) {
        Optional<User> userOpt = userRepository.findByUsername(request.username());
        if (userOpt.isEmpty()) {
            return unauthorizedResponse();
        }

        User user = userOpt.get();
        if (!passwordEncoder.matches(request.password(), user.passwordHash())) {
            return unauthorizedResponse();
        }

        String token = jwtService.generateToken(user.username(), user.role());
        LoginResponse response = new LoginResponse(
                token,
                "Bearer",
                jwtService.getExpirationMs(),
                HtmlUtils.htmlEscape(user.username())
        );
        return ResponseEntity.ok(response);
    }

    private ResponseEntity<ApiErrorResponse> unauthorizedResponse() {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(
                new ApiErrorResponse(
                        HttpStatus.UNAUTHORIZED.value(),
                        "Unauthorized",
                        "Invalid username or password",
                        Instant.now()
                )
        );
    }
}

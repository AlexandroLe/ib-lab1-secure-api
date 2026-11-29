package ru.itmo.ib.secureapi.service;

import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import ru.itmo.ib.secureapi.repository.NoteRepository;
import ru.itmo.ib.secureapi.repository.UserRepository;

@Component
public class DataInitializer implements CommandLineRunner {

    private final UserRepository userRepository;
    private final NoteRepository noteRepository;
    private final PasswordEncoder passwordEncoder;

    public DataInitializer(
            UserRepository userRepository,
            NoteRepository noteRepository,
            PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.noteRepository = noteRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public void run(String... args) {
        if (userRepository.count() == 0) {
            userRepository.save("student", passwordEncoder.encode("StrongPass!2026"), "USER");
            userRepository.save("admin", passwordEncoder.encode("AdminSecure!2026"), "ADMIN");
        }

        if (noteRepository.count() == 0) {
            noteRepository.create(
                    "OWASP A01: Broken Access Control",
                    "All protected endpoints verify JWT signature and expiration via JwtAuthenticationFilter.",
                    "admin"
            );
            noteRepository.create(
                    "OWASP A03: Injection Prevention",
                    "All SQL queries use JdbcTemplate with parameterized PreparedStatements.",
                    "student"
            );
        }
    }
}

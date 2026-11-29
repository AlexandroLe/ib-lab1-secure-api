package ru.itmo.ib.secureapi.repository;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;
import ru.itmo.ib.secureapi.model.User;

import java.util.List;
import java.util.Optional;

@Repository
public class UserRepository {

    private static final String FIND_BY_USERNAME_SQL =
            "SELECT id, username, password_hash, role FROM users WHERE username = ?";

    private static final String COUNT_SQL =
            "SELECT COUNT(*) FROM users";

    private static final String INSERT_USER_SQL =
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)";

    private static final RowMapper<User> USER_ROW_MAPPER = (rs, rowNum) -> new User(
            rs.getLong("id"),
            rs.getString("username"),
            rs.getString("password_hash"),
            rs.getString("role")
    );

    private final JdbcTemplate jdbcTemplate;

    public UserRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public Optional<User> findByUsername(String username) {
        List<User> results = jdbcTemplate.query(FIND_BY_USERNAME_SQL, USER_ROW_MAPPER, username);
        return results.stream().findFirst();
    }

    public long count() {
        Long count = jdbcTemplate.queryForObject(COUNT_SQL, Long.class);
        return count != null ? count : 0L;
    }

    public void save(String username, String passwordHash, String role) {
        jdbcTemplate.update(INSERT_USER_SQL, username, passwordHash, role);
    }
}

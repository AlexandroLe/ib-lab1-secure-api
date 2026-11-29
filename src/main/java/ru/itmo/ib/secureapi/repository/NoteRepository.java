package ru.itmo.ib.secureapi.repository;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Repository;
import ru.itmo.ib.secureapi.model.NoteItem;

import java.sql.PreparedStatement;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;

@Repository
public class NoteRepository {

    private static final String FIND_ALL_SQL =
            "SELECT id, title, content, author, created_at FROM notes ORDER BY id ASC";

    private static final String COUNT_SQL =
            "SELECT COUNT(*) FROM notes";

    private static final String INSERT_NOTE_SQL =
            "INSERT INTO notes (title, content, author, created_at) VALUES (?, ?, ?, ?)";

    private static final RowMapper<NoteItem> NOTE_ROW_MAPPER = (rs, rowNum) -> {
        Timestamp ts = rs.getTimestamp("created_at");
        Instant createdAt = ts != null ? ts.toInstant() : Instant.now();
        return new NoteItem(
                rs.getLong("id"),
                rs.getString("title"),
                rs.getString("content"),
                rs.getString("author"),
                createdAt
        );
    };

    private final JdbcTemplate jdbcTemplate;

    public NoteRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public List<NoteItem> findAll() {
        return jdbcTemplate.query(FIND_ALL_SQL, NOTE_ROW_MAPPER);
    }

    public long count() {
        Long count = jdbcTemplate.queryForObject(COUNT_SQL, Long.class);
        return count != null ? count : 0L;
    }

    public NoteItem create(String title, String content, String author) {
        Instant now = Instant.now();
        KeyHolder keyHolder = new GeneratedKeyHolder();

        jdbcTemplate.update(connection -> {
            PreparedStatement ps = connection.prepareStatement(INSERT_NOTE_SQL, new String[]{"id"});
            try {
                ps.setString(1, title);
                ps.setString(2, content);
                ps.setString(3, author);
                ps.setTimestamp(4, Timestamp.from(now));
                return ps;
            } catch (Exception ex) {
                ps.close();
                throw ex;
            }
        }, keyHolder);

        Number key = keyHolder.getKey();
        long id = key != null ? key.longValue() : 0L;
        return new NoteItem(id, title, content, author, now);
    }
}

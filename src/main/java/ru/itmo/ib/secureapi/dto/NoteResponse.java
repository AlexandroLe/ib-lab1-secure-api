package ru.itmo.ib.secureapi.dto;

import java.time.Instant;

public record NoteResponse(
        Long id,
        String title,
        String content,
        String author,
        Instant createdAt
) {
}

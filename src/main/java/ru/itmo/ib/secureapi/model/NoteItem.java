package ru.itmo.ib.secureapi.model;

import java.time.Instant;

public record NoteItem(Long id, String title, String content, String author, Instant createdAt) {
}

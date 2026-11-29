package ru.itmo.ib.secureapi.model;

public record User(Long id, String username, String passwordHash, String role) {
}

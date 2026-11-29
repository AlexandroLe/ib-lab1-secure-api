package ru.itmo.ib.secureapi.dto;

public record LoginResponse(
        String token,
        String tokenType,
        long expiresInMs,
        String username
) {
}

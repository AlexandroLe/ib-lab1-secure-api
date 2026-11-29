package ru.itmo.ib.secureapi.controller;

import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.HtmlUtils;
import ru.itmo.ib.secureapi.dto.NoteRequest;
import ru.itmo.ib.secureapi.dto.NoteResponse;
import ru.itmo.ib.secureapi.model.NoteItem;
import ru.itmo.ib.secureapi.repository.NoteRepository;

import java.util.List;

@RestController
@RequestMapping("/api")
public class DataController {

    private final NoteRepository noteRepository;

    public DataController(NoteRepository noteRepository) {
        this.noteRepository = noteRepository;
    }

    @GetMapping("/data")
    public ResponseEntity<List<NoteResponse>> getData() {
        List<NoteResponse> sanitized = noteRepository.findAll()
                .stream()
                .map(this::toSanitizedResponse)
                .toList();
        return ResponseEntity.ok(sanitized);
    }

    @PostMapping("/data")
    public ResponseEntity<NoteResponse> createData(
            @Valid @RequestBody NoteRequest request,
            Authentication authentication) {
        String author = authentication != null ? authentication.getName() : "unknown";
        NoteItem created = noteRepository.create(
                request.title().trim(),
                request.content().trim(),
                author
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(toSanitizedResponse(created));
    }

    private NoteResponse toSanitizedResponse(NoteItem item) {
        return new NoteResponse(
                item.id(),
                HtmlUtils.htmlEscape(item.title()),
                HtmlUtils.htmlEscape(item.content()),
                HtmlUtils.htmlEscape(item.author()),
                item.createdAt()
        );
    }
}

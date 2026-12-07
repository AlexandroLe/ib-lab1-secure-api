# Лабораторная работа №1: Разработка защищенного REST API с интеграцией в CI/CD

Учебный backend-сервис на **Java 21 + Spring Boot 4.2.0**, реализующий защищенный REST API с аутентификацией на базе **JWT** и **BCrypt**, защитой от **SQL Injection** и **XSS**, а также автоматизированным CI/CD pipeline в **GitHub Actions** с инструментами **SAST** (SpotBugs + FindSecBugs) и **SCA** (OWASP Dependency-Check).

---

## Содержание

- [Описание проекта и стек](#описание-проекта-и-стек)
- [Эндпоинты API и примеры вызовов](#эндпоинты-api-и-примеры-вызовов)
- [Реализованные меры защиты](#реализованные-меры-защиты)
- [CI/CD Pipeline (SAST и SCA)](#cicd-pipeline-sast-и-sca)
- [Локальный запуск и тестирование](#локальный-запуск-и-тестирование)
- [Скриншоты отчетов SAST/SCA](#скриншоты-отчетов-sastsca)

---

## Описание проекта и стек

- **Язык и платформа:** Java 21 (Eclipse Temurin)
- **Фреймворк:** Spring Boot 4.2.0 (`spring-boot-starter-web`, `spring-boot-starter-security`, `spring-boot-starter-jdbc`, `spring-boot-starter-validation`)
- **База данных:** H2 (in-memory, инициализируется через `schema.sql` и `DataInitializer`)
- **Аутентификация:** JJWT 0.12.6 (HMAC-SHA), `BCryptPasswordEncoder` (cost factor 12)
- **Сборка:** Maven + Maven Wrapper (`mvnw` / `mvnw.cmd`)
- **CI/CD:** GitHub Actions (`.github/workflows/ci.yml`)
- **SAST:** SpotBugs + FindSecBugs
- **SCA:** OWASP Dependency-Check

### Предустановленные учетные записи (для тестирования)

| Логин | Пароль | Роль |
|---|---|---|
| `student` | `StrongPass!2026` | `USER` |
| `admin` | `AdminSecure!2026` | `ADMIN` |

---

## Эндпоинты API и примеры вызовов

### 1. `POST /auth/login` — Аутентификация пользователя (публичный)

Принимает логин и пароль, проверяет хэш пароля через BCrypt и при успехе возвращает JWT-токен.

```bash
curl -X POST http://localhost:8080/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"student","password":"StrongPass!2026"}'
```

**Ответ (`200 OK`):**
```json
{
  "token": "eyJhbGciOiJIUzM4NCJ9...",
  "tokenType": "Bearer",
  "expiresInMs": 3600000,
  "username": "student"
}
```

### 2. `GET /api/data` — Получение списка заметок (защищенный)

Требует заголовок `Authorization: Bearer <token>`. Без токена или с невалидным токеном возвращает `401 Unauthorized`.

```bash
curl -X GET http://localhost:8080/api/data \
  -H "Authorization: Bearer <JWT_TOKEN>"
```

### 3. `POST /api/data` — Создание новой заметки (защищенный)

Требует валидный JWT-токен. Валидирует входные поля (`@NotBlank`, `@Size`), сохраняет запись через параметризованный SQL-запрос и возвращает экранированный JSON (`201 Created`).

```bash
curl -X POST http://localhost:8080/api/data \
  -H "Authorization: Bearer <JWT_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"title":"Security Note","content":"Prepared statements prevent SQLi."}'
```

---

## Реализованные меры защиты

### 1. Защита от SQL-инъекций (OWASP A03:2021 — Injection)
- Все SQL-запросы в `UserRepository` и `NoteRepository` выполняются через `JdbcTemplate` с **параметризованными запросами (`PreparedStatement`)** и плейсхолдерами `?`.
- Конкатенация пользовательского ввода со строками SQL полностью исключена.
- При попытке передать payload вроде `' OR '1'='1` в поле `username` база данных ищет пользователя с буквальным именем `' OR '1'='1` и возвращает пустой результат (`401 Unauthorized`).

### 2. Защита от XSS (Cross-Site Scripting)
- Все пользовательские данные (`title`, `content`, `author`, `username`, сообщения об ошибках валидации) перед возвратом в JSON-ответах экранируются с помощью встроенной функции Spring Framework `HtmlUtils.htmlEscape(...)` (`DataController`, `AuthController`, `GlobalExceptionHandler`).
- Например, строка `<script>alert(1)</script>` преобразуется в `&lt;script&gt;alert(1)&lt;/script&gt;`.
- Дополнительно в `SecurityConfig` настроены защитные HTTP-заголовки:
  - `X-Content-Type-Options: nosniff`
  - `X-XSS-Protection: 1; mode=block`
  - `X-Frame-Options: DENY`
  - `Content-Security-Policy: default-src 'none'`

### 3. Защита от Broken Authentication (OWASP A07:2021)
- **Хэширование паролей:** пароли хранятся исключительно в виде хэшей `BCryptPasswordEncoder(12)` с уникальной случайной солью; открытый текст не сохраняется и не логируется.
- **JWT-токены:** при успешном входе `JwtService` выдает подписанный HMAC-SHA токен со сроком действия (`exp` = 1 час).
- **Middleware-фильтр:** `JwtAuthenticationFilter` (наследуется от `OncePerRequestFilter`) перехватывает каждый запрос, извлекает Bearer-токен, проверяет подпись и срок действия, и устанавливает контекст безопасности Spring Security (`SecurityContextHolder`). Все эндпоинты, кроме `/auth/login`, закрыты политикой `.anyRequest().authenticated()`.
- **Stateless-сессия:** `SessionCreationPolicy.STATELESS` гарантирует отсутствие серверных HTTP-сессий.

---

## CI/CD Pipeline (SAST и SCA)

Конфигурация находится в [`.github/workflows/ci.yml`](.github/workflows/ci.yml) и запускается автоматически при каждом `push` и `pull_request` в ветки `main` / `master`:

1. **Build & Test:** `./mvnw -B clean test` — компиляция и прогон интеграционных тестов (`SecureApiIntegrationTest`).
2. **SAST (Static Application Security Testing):** `./mvnw -B spotbugs:check` — статический анализ байт-кода с плагином **FindSecBugs** (`effort: Max`, `threshold: Low`, `failOnError: true`). Отчет `target/spotbugsXml.xml` загружается как artifact.
3. **SCA (Software Composition Analysis):** `./mvnw -B org.owasp:dependency-check-maven:check` — проверка всех зависимостей проекта по базе NVD на известные CVE (`failBuildOnCVSS: 7`). Отчеты `dependency-check-report.html` и `.json` загружаются как artifact.

---

## Локальный запуск и тестирование

```bash
# Запуск тестов и SAST (SpotBugs + FindSecBugs)
./mvnw test spotbugs:check

# Запуск приложения на http://localhost:8080
./mvnw spring-boot:run
```

На Windows используйте `.\mvnw.cmd` вместо `./mvnw`.

---

## Скриншоты отчетов SAST/SCA

Успешный прогон CI/CD pipeline (`Build, Test, SAST & SCA`) в GitHub Actions с выгруженными артефактами `spotbugs-sast-report` и `owasp-dependency-check-report`:

![Успешный запуск GitHub Actions (SAST + SCA)](docs/actions-success.png)

- **Репозиторий:** https://github.com/AlexandroLe/ib-lab1-secure-api
- **Раздел Actions:** https://github.com/AlexandroLe/ib-lab1-secure-api/actions

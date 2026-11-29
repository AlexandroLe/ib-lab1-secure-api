# Подробное техническое описание проекта (Что и как сделано)

Этот документ максимально подробно описывает архитектуру, реализацию каждого компонента, механизмы безопасности и работу CI/CD-конвейера для лабораторной работы №1 по дисциплине «Информационная безопасность».

---

## 1. Структура репозитория

```text
ib-lab1-secure-api/
├── .github/
│   └── workflows/
│       └── ci.yml                       # GitHub Actions pipeline (Tests + SAST + SCA)
├── .mvn/wrapper/
│   └── maven-wrapper.properties         # Конфигурация Maven Wrapper (Maven 3.9.9)
├── src/
│   ├── main/
│   │   ├── java/ru/itmo/ib/secureapi/
│   │   │   ├── SecureApiApplication.java        # Точка входа Spring Boot
│   │   │   ├── config/
│   │   │   │   └── SecurityConfig.java          # Цепочка фильтров безопасности, заголовки, BCrypt
│   │   │   ├── controller/
│   │   │   │   ├── AuthController.java          # POST /auth/login
│   │   │   │   ├── DataController.java          # GET /api/data и POST /api/data
│   │   │   │   └── GlobalExceptionHandler.java  # Обработка ошибок валидации без утечки стектрейсов
│   │   │   ├── dto/
│   │   │   │   ├── ApiErrorResponse.java        # Единый формат JSON-ошибки
│   │   │   │   ├── LoginRequest.java            # DTO запроса логина с Bean Validation
│   │   │   │   ├── LoginResponse.java           # DTO ответа с JWT
│   │   │   │   ├── NoteRequest.java             # DTO создания заметки с Bean Validation
│   │   │   │   └── NoteResponse.java            # DTO заметки для ответа
│   │   │   ├── model/
│   │   │   │   ├── NoteItem.java                # Доменная модель заметки
│   │   │   │   └── User.java                    # Доменная модель пользователя
│   │   │   ├── repository/
│   │   │   │   ├── NoteRepository.java          # JDBC-репозиторий заметок (PreparedStatement)
│   │   │   │   └── UserRepository.java          # JDBC-репозиторий пользователей (PreparedStatement)
│   │   │   ├── security/
│   │   │   │   ├── JwtAuthenticationFilter.java # Middleware-фильтр проверки JWT
│   │   │   │   └── JwtService.java              # Генерация и верификация JWT (JJWT)
│   │   │   └── service/
│   │   │       └── DataInitializer.java         # Начальное заполнение БД тестовыми данными
│   │   └── resources/
│   │       ├── application.yml                  # Конфигурация H2, порта и JWT
│   │       └── schema.sql                       # DDL-схема таблиц users и notes
│   └── test/
│       └── java/ru/itmo/ib/secureapi/
│           └── SecureApiIntegrationTest.java    # 5 интеграционных тестов (MockMvc)
├── .gitignore
├── mvnw / mvnw.cmd                      # Скрипты запуска Maven без глобальной установки
├── pom.xml                              # Зависимости + плагины SpotBugs/FindSecBugs/Dependency-Check
├── spotbugs-exclude.xml                 # Исключения ложных срабатываний SAST
├── README.md                            # Документация для сдачи
├── HOW_IT_WORKS.md                      # Этот файл
└── DEFENSE_GUIDE.md                     # Шпаргалка для защиты
```

---

## 2. Как работает приложение (пошаговый жизненный цикл запроса)

### Шаг 1. Инициализация при старте
1. При запуске `SecureApiApplication` Spring Boot поднимает встроенную базу данных **H2** (`jdbc:h2:mem:securedb;DB_CLOSE_DELAY=-1`).
2. `spring.sql.init.mode: always` автоматически выполняет `schema.sql`, создавая таблицы `users` и `notes`.
3. `DataInitializer` (реализует `CommandLineRunner`) проверяет, пусты ли таблицы, и добавляет:
   - Двух пользователей: `student` (пароль `StrongPass!2026`, роль `USER`) и `admin` (пароль `AdminSecure!2026`, роль `ADMIN`). Пароли **нигде не хранятся в открытом виде** — при записи они сразу пропускаются через `passwordEncoder.encode(...)` (BCrypt с cost factor 12).
   - Две демонстрационные заметки по OWASP Top 10.

### Шаг 2. Цепочка безопасности (`SecurityConfig`)
Каждый входящий HTTP-запрос проходит через `SecurityFilterChain`:
- **Stateless-режим (`SessionCreationPolicy.STATELESS`):** сервер не создает HTTP-сессий (`JSESSIONID`) и не хранит состояние клиента в памяти.
- **CSRF отключен (`csrf.disable()`):** так как API не использует сессионные cookie, а аутентификация идет через заголовок `Authorization: Bearer <token>`, браузер не может автоматически подставить токен при межсайтовом запросе (CSRF-атака невозможна).
- **Защитные HTTP-заголовки:**
  - `Content-Security-Policy: default-src 'none'` — запрещает исполнение любых скриптов/ресурсов, если ответ вдруг откроют в браузере.
  - `X-XSS-Protection: 1; mode=block` и `X-Content-Type-Options: nosniff` — защита от MIME-sniffing и legacy XSS.
  - `X-Frame-Options: DENY` — запрет встраивания в `<iframe>` (защита от Clickjacking).
- **Авторизация маршрутов:**
  - `POST /auth/login` открыт (`permitAll()`).
  - Любые другие запросы (включая `GET /api/data` и `POST /api/data`) требуют аутентификации (`authenticated()`).
- **Обработка отсутствующего токена (`authenticationEntryPoint`):** вместо редиректа на HTML-страницу логина возвращается строгий JSON `401 Unauthorized` с типом `ApiErrorResponse`.

### Шаг 3. Проверка JWT (`JwtAuthenticationFilter` + `JwtService`)
Перед стандартным фильтром `UsernamePasswordAuthenticationFilter` встроен наш `JwtAuthenticationFilter` (наследник `OncePerRequestFilter`, гарантирующего однократный вызов на каждый запрос):
1. Проверяет наличие заголовка `Authorization` и префикса `"Bearer "`.
2. Если заголовка нет — передает управление дальше (Spring Security сам отклонит запрос с `401`, если маршрут защищенный).
3. Если токен есть — вызывает `jwtService.isTokenValid(token)`:
   - `JwtService` использует `SecretKey` (HMAC-SHA, минимум 256 бит, берется из переменной окружения `JWT_SECRET` или значения по умолчанию для dev-среды).
   - Проверяет цифровую подпись токена, наличие `sub` (имени пользователя) и то, что `exp` (время истечения) еще не наступило.
   - При любой ошибке (поддельная подпись, истекший токен, битый формат) `JwtException` перехватывается, `SecurityContextHolder.clearContext()` очищает контекст, и запрос отклоняется с `401 Unauthorized`.
4. Если токен валиден — из `Claims` извлекаются `sub` и `role`, создается `UsernamePasswordAuthenticationToken` и помещается в `SecurityContextHolder`.

---

## 3. Детальный разбор эндпоинтов и защиты от уязвимостей

### `POST /auth/login` (`AuthController`)
1. Входные данные валидируются аннотациями `@Valid` в `LoginRequest` (`@NotBlank`, `@Size(max = 64)` для логина и `@Size(max = 128)` для пароля).
2. `UserRepository.findByUsername(request.username())` выполняет параметризованный запрос:
   ```sql
   SELECT id, username, password_hash, role FROM users WHERE username = ?
   ```
   Благодаря `PreparedStatement` значение `request.username()` передается как **данные**, а не как часть SQL-кода. Даже если злоумышленник передаст `' OR '1'='1`, СУБД будет искать пользователя с точным именем `' OR '1'='1` и ничего не найдет.
3. Если пользователь найден, `passwordEncoder.matches(request.password(), user.passwordHash())` сравнивает введенный пароль с BCrypt-хэшем (извлекая соль из самой строки хэша).
4. При несовпадении возвращается единое сообщение `"Invalid username or password"` (`401 Unauthorized`) — это защищает от **User Enumeration** (злоумышленник не узнает, существует ли такой логин).
5. При успехе генерируется JWT со сроком жизни 1 час (`3600000` мс).

### `GET /api/data` и `POST /api/data` (`DataController`)
- `GET /api/data` достает все заметки из `NoteRepository.findAll()` и каждую прогоняет через `toSanitizedResponse(...)`.
- `POST /api/data` принимает `NoteRequest` (`@NotBlank`, `@Size`), берет имя автора из `Authentication.getName()` (из проверенного JWT, а не из тела запроса — это защищает от подмены автора!), вставляет запись через `PreparedStatement` с возвратом сгенерированного `id` (`new String[]{"id"}`) и возвращает `201 Created`.
- **Защита от XSS:** метод `toSanitizedResponse` применяет `HtmlUtils.htmlEscape(...)` ко всем строковым полям (`title`, `content`, `author`). Все спецсимволы HTML (`<`, `>`, `&`, `"`, `'`) заменяются на HTML-сущности (`&lt;`, `&gt;`, `&amp;`, `&quot;`, `&#39;`).

### `GlobalExceptionHandler`
Перехватывает `MethodArgumentNotValidException` (ошибки валидации DTO) и возвращает аккуратный `400 Bad Request` с экранированными через `HtmlUtils.htmlEscape` сообщениями об ошибках, не раскрывая внутренние стектрейсы и структуру классов (защита от Information Disclosure).

---

## 4. Как работает CI/CD и статический/композиционный анализ

Файл `.github/workflows/ci.yml` реализует автоматический конвейер DevSecOps:
1. **Триггеры:** `push` и `pull_request` в `main`/`master`.
2. **Среда:** `ubuntu-latest`, JDK 21 (Temurin), кэширование зависимостей Maven (`~/.m2`).
3. **Тесты:** `./mvnw -B clean test` запускает `SecureApiIntegrationTest` (5 сценариев через `MockMvc`).
4. **SAST (`spotbugs-maven-plugin` + `findsecbugs-plugin`):**
   - Анализирует скомпилированный байт-код (`target/classes`) на максимальной глубине (`effort: Max`, `threshold: Low`).
   - В ходе локальной проверки SpotBugs выявил 2 реальных замечания среднего уровня (`Medium`):
     - `CT_CONSTRUCTOR_THROW` в `JwtService` (риск Finalizer-атаки при выбросе исключения из конструктора не-final класса) — **исправлено** добавлением модификатора `final` к классу `JwtService`.
     - `OBL_UNSATISFIED_OBLIGATION_EXCEPTION_EDGE` в `NoteRepository` (риск утечки `PreparedStatement` при исключении до возврата из лямбды) — **исправлено** блоком `try-catch` с явным `ps.close()`.
   - Информационный маркер `SPRING_ENDPOINT` исключен в `spotbugs-exclude.xml`.
   - Итоговый прогон: **0 bugs, 0 errors**.
5. **SCA (`dependency-check-maven`):**
   - Проверяет все транзитивные зависимости (`spring-boot`, `jjwt`, `h2`, `jackson` и др.) по базе NVD.
   - Порог падения сборки: `failBuildOnCVSS: 7` (High/Critical уязвимости ломают пайплайн).
   - Генерирует и загружает в артефакты GitHub Actions отчеты в форматах `HTML` и `JSON`.

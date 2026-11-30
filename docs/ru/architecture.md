# Архитектура

## Обзор и принципы

Слоистый Python CLI с корнем композиции, процедурными сервисами этапов и явными структурными контрактами. Это не распределённая микросервисная система: корневые обёртки `services/` — отдельные скрипты входа во внутренние компоненты. Управление приложением отделено от парсинга, процессов, представления и сериализации. Часть устаревших импортов сохранена для совместимости.

## Структура исходного кода

Ниже перечислены значимые модули, скрипты и тесты релиза. Документация, runtime `bin/`, генерируемые `Results/`, кэши и установленные внешние репозитории исключены из развёрнутого дерева исходников; их структуру см. в [Документации](README.md) и [Результатах](output.md).

```text
Recon-Attack-Surface-Discovery/
├── .github/
│   └── workflows/
│       ├── ci.yml  # CI: smoke и unit-тесты
│       └── install-audit.yml  # CI-аудит установки
├── examples/
│   └── theharvester.env.example  # Пример опциональной конфигурации API
├── scripts/
│   ├── build-release.py  # Упаковка релиза
│   ├── harvester-inventory.py  # Инвентаризация среды theHarvester
│   ├── install-go.sh  # Установка управляемого Go
│   ├── runtime-inventory.py  # Диагностика среды
│   └── runtime.sh  # Пути среды и выбор Python
├── services/
│   ├── input_service/
│   │   └── main.py  # Обёртка сервиса ввода
│   ├── orchestrator_service/
│   │   └── main.py  # Обёртка оркестратора
│   └── tool_service/
│       └── main.py  # Обёртка управления инструментами
├── src/
│   ├── recon_attack_surface_discovery/
│   │   ├── app/
│   │   │   ├── workflows/
│   │   │   │   ├── __init__.py  # Инициализация / экспорты пакета
│   │   │   │   ├── console_session.py  # Жизненный цикл сессии и сохранение отчёта
│   │   │   │   ├── dependencies.py  # Контракт зависимостей workflow
│   │   │   │   ├── pipeline.py  # Точка входа или последовательность этапов
│   │   │   │   └── recon.py  # Адаптер оркестратора
│   │   │   ├── __init__.py  # Инициализация / экспорты пакета
│   │   │   ├── __main__.py  # Точка входа модуля
│   │   │   ├── bootstrap.py  # Вход приложения
│   │   │   ├── cli.py  # Парсинг аргументов и RunConfig
│   │   │   └── wiring.py  # Корень композиции
│   │   ├── infrastructure/
│   │   │   ├── __init__.py  # Инициализация / экспорты пакета
│   │   │   ├── configuration.py  # Каталог инструментов и настройки среды
│   │   │   ├── events.py  # Шина событий
│   │   │   ├── install.py  # Установка внешних релизов
│   │   │   ├── parallel.py  # Параллельные задания и checkpoints
│   │   │   ├── process_progress.py  # Адаптер прогресса процессов
│   │   │   ├── run_journal.py  # Диагностика и артефакты запуска
│   │   │   ├── runtime.py  # Управление процессами и сигналами
│   │   │   ├── runtime_guard.py  # Проверки безопасности среды
│   │   │   └── workspace.py  # Файловая структура проекта
│   │   ├── services/
│   │   │   ├── discovery/
│   │   │   │   ├── __init__.py  # Инициализация / экспорты пакета
│   │   │   │   ├── active_dns.py  # Помощники словарей и wildcard
│   │   │   │   ├── active_stage.py  # Активный DNS-этап
│   │   │   │   ├── passive.py  # Парсинг и нормализация OSINT
│   │   │   │   └── passive_stage.py  # Выполнение OSINT-этапа
│   │   │   ├── scope/
│   │   │   │   ├── __init__.py  # Инициализация / экспорты пакета
│   │   │   │   └── target_scope.py  # Принадлежность scope и регистрация отказов
│   │   │   ├── __init__.py  # Инициализация / экспорты пакета
│   │   │   ├── enrichment.py  # Парсинг и нормализация вывода инструментов
│   │   │   ├── enrichment_stage.py  # Адаптеры исполнения инструментов
│   │   │   ├── export_policy.py  # Правила допуска Dashboard
│   │   │   ├── graph.py  # Граф и контракт экспорта
│   │   │   ├── input_service.py  # Ввод, запросы и DNS-помощники
│   │   │   ├── orchestrator_service.py  # Устаревший alias модуля
│   │   │   ├── reporting.py  # Сохранение и provenance
│   │   │   ├── source_notes.py  # Форматирование заметок экспорта
│   │   │   ├── standardization.py  # Группировка и применение результатов
│   │   │   ├── standardization_stage.py  # Этапы DNS/HTTP-допуска и объединения
│   │   │   ├── tool_service.py  # Готовность, установка и ключи API
│   │   │   ├── url_report.py  # Экспорт URL и сводки статусов
│   │   │   └── web_stage.py  # Выбор seeds и интеграция веб-сессии
│   │   ├── shared/
│   │   │   ├── __init__.py  # Инициализация / экспорты пакета
│   │   │   ├── contracts.py  # Структурные контракты / контракты данных
│   │   │   ├── errors.py  # Общие типы исключений
│   │   │   ├── models.py  # RunConfig и нормализованные активы
│   │   │   └── normalization.py  # Нормализация адресов
│   │   ├── ui/
│   │   │   ├── components/
│   │   │   │   ├── __init__.py  # Инициализация / экспорты пакета
│   │   │   │   ├── blocks.py  # Консольные блоки
│   │   │   │   ├── progress.py  # Компоненты прогресса
│   │   │   │   └── prompts.py  # Компоненты запросов
│   │   │   ├── __init__.py  # Инициализация / экспорты пакета
│   │   │   ├── adapter.py  # Реализация консольного порта
│   │   │   ├── console.py  # Консольный фасад совместимости
│   │   │   ├── presenter.py  # Помощники представления
│   │   │   ├── scan_view.py  # Компактное представление шести этапов
│   │   │   ├── theme.py  # Тема терминала
│   │   │   └── views.py  # Представления конфигурации и этапов
│   │   ├── web_discovery/
│   │   │   ├── __init__.py  # Инициализация / экспорты пакета
│   │   │   ├── budget.py  # Учёт веб-покрытия
│   │   │   ├── classification.py  # Классификация ресурсов и наблюдений
│   │   │   ├── contracts.py  # Структурные контракты / контракты данных
│   │   │   ├── extractors.py  # Статическое извлечение данных
│   │   │   ├── navigation.py  # Очередь, редиректы и обход ресурсов
│   │   │   ├── normalization.py  # Нормализация адресов
│   │   │   ├── observations.py  # Ограниченный реестр provenance
│   │   │   ├── presentation.py  # Сводки веб-страниц
│   │   │   ├── scope.py  # Scope веб-запросов и DNS-контроль
│   │   │   ├── service.py  # Фасад сессии веб-исследования
│   │   │   └── transport.py  # Транспорт HTTP(S) и сессии
│   │   ├── __init__.py  # Инициализация / экспорты пакета
│   │   ├── __main__.py  # Точка входа модуля
│   │   └── compatibility.py  # Адаптеры совместимости
│   └── pipeline.py  # Точка входа или последовательность этапов
├── tests/
│   ├── fixtures/
│   │   └── architecture_golden.json  # Фикстура архитектурного контракта
│   ├── test_architecture.py  # Тесты: architecture
│   ├── test_architecture_finalization.py  # Тесты: architecture finalization
│   ├── test_cli_config.py  # Тесты: cli config
│   ├── test_compact_pipeline_ui.py  # Тесты: compact pipeline ui
│   ├── test_console_ui.py  # Тесты: console ui
│   ├── test_discovery_pipeline.py  # Тесты: discovery pipeline
│   ├── test_final_stabilization.py  # Тесты: final stabilization
│   ├── test_functional_fixes.py  # Тесты: functional fixes
│   ├── test_functional_stabilization.py  # Тесты: functional stabilization
│   ├── test_hardening_wave.py  # Тесты: hardening wave
│   ├── test_http_summary.py  # Тесты: http summary
│   ├── test_preparatory_fixes.py  # Тесты: preparatory fixes
│   ├── test_recon_export.py  # Тесты: recon export
│   ├── test_release_installation.py  # Тесты: release installation
│   ├── test_release_port_policy.py  # Тесты: release port policy
│   ├── test_run_diagnostics.py  # Тесты: run diagnostics
│   ├── test_runtime_isolation.py  # Тесты: runtime isolation
│   ├── test_security_diagnostics.py  # Тесты: security diagnostics
│   ├── test_tool_readiness.py  # Тесты: tool readiness
│   ├── test_url_report_ui.py  # Тесты: url report ui
│   ├── test_web_depths.py  # Тесты: web depths
│   ├── test_web_extractors.py  # Тесты: web extractors
│   ├── test_web_normalization.py  # Тесты: web normalization
│   ├── test_web_pipeline.py  # Тесты: web pipeline
│   ├── test_web_scope.py  # Тесты: web scope
│   ├── test_web_service.py  # Тесты: web service
│   ├── test_web_transport.py  # Тесты: web transport
│   └── web_fixture.py  # Локальная HTTP-фикстура
├── .dockerignore  # Исключения контекста сборки
├── .gitignore  # Исключения Git
├── Dockerfile  # Сборка контейнера
├── LICENSE  # Лицензия проекта
├── README.md  # Введение в проект
├── THIRD_PARTY_NOTICES.md  # Уведомления о сторонних компонентах
├── app.py  # Точка входа Python
├── install.sh  # Установщик платформ
├── main.py  # Устаревшая точка входа
├── pyproject.toml  # Метаданные пакета и консольная точка входа
├── recon-attack-surface-discovery  # Shell-launcher
└── requirements.txt  # Декларация зависимостей
```

## Application Layer

`bootstrap.main(argv)` создаёт оркестратор через `wiring.build_orchestrator()`. `wiring` передаёт новые `EventBus`, `ConsoleAdapter`, `CompactPipelineView`, сервисы и `WorkflowDependencies`. `app/cli.py` преобразует аргументы в `RunConfig`; `console_session` управляет подготовкой, журналом запуска и сохранением. `pipeline` определяет порядок этапов; `recon.PipelineOrchestratorService` делегирует исторические имена методов независимым реализациям. Alias совместимости в `services/orchestrator_service.py` сохраняет идентичность класса/модуля.

## Service Layer

Адаптеры обнаружения собирают пассивные и опциональные активные записи. Сервисы стандартизации формируют нормализованные активы, IP-группы, unresolved и unmapped. `web_stage` преобразует записи отчёта в seeds и объединяет кандидатов через стандартизацию. Адаптеры обогащения исполняют внешние инструменты, а `enrichment` разбирает результаты. `graph` владеет контрактом Dashboard; `export_policy` определяет экспортный допуск; `reporting` сохраняет диагностическое и импортное представления; `url_report` формирует отдельный каталог без сетевых запросов.

## Подсистема Web Discovery

Фасад сервиса координирует `ScopeGuard`, `Budget`, `ObservationLedger`, `NavigationEngine` и `HttpTransport`. Экстракторы, классификация и нормализация — отдельные утилиты содержимого. `contracts` определяет объекты seed, request, response, observation, candidate, policy и result. Основной и дополнительный проходы используют общую ограниченную сессию. См. [Веб-исследование](web-discovery.md).

## Infrastructure Layer

Workspace-константы централизуют пути проекта. Модули runtime/install управляют subprocess, готовностью среды и платформенными проверками; параллельное исполнение и прогресс — инфраструктурные адаптеры. `configuration` содержит спецификации инструментов и настройки workers. `events` и `run_journal` отделяют операционные события от метаданных команд и HTTP. Журнал использует контекст текущего запуска и синхронизированное дописывание.

## User Interface Layer и Shared Components

UI отображает запросы, блоки, компактные сводки этапов и темы терминала. Получает данные от приложения/сервисов и не определяет политику обнаружения/экспорта. Общие неизменяемые dataclass (`RunConfig`, `NormalizedAsset`), ошибки и Protocol-интерфейсы задают общие контракты. Устаревшие пути могут импортировать адаптеры совместимости; основной маршрут приложения использует внедрённые зависимости.

## Зависимости и потоки данных

```mermaid
flowchart TD
 L[Launchers] --> W[Bootstrap и wiring]
 W --> A[Application workflow]
 W --> U[Консольный адаптер и view]
 A --> S[Сервисы этапов]
 S --> X[Web discovery]
 S --> I[Инфраструктура и внешние инструменты]
 A --> R[Отчётность и граф]
 A --> U
 S --> C[Общие контракты и модели]
 X --> C
 R --> C
```

Сервисы этапов работают через структурные протоколы зависимостей вместо создания нового оркестратора. Текущий словарь отчёта принадлежит workflow и обновляется по завершении заданий. DNS-кэши и кэши сессии относятся к запуску; снимок событий и отчёт передаются сериализаторам. Прерывание процесса использует сигнальное состояние runtime; веб-сессия закрывается в `finally`. Жизненный цикл данных см. в [Функциональности](functionality.md), публичный контракт — в [Результатах](output.md).

## Ошибки и расширяемость

Общие ошибки различают pipeline, ввод, установку, прерывание инструмента и корректную остановку. Частичные результаты и ограничения покрытия сохраняются по возможности. Расширяйте соответствующий сервис/адаптер, оставляйте управление в application и сохраняйте контракты вывода и совместимости. Новые типы вывода не должны неявно менять Dashboard JSON; новое сетевое поведение требует отдельной проверки scope-политики.

## Тестирование

CI выполняет `python3 app.py --help` и `python3 -m unittest discover -s tests -v` на Ubuntu/macOS и Python 3.10/3.12. Тесты охватывают архитектуру и совместимость, изоляцию/установку/готовность среды, порядок pipeline, нормализацию и scope, статическое извлечение/глубину/транспорт, допуск провайдеров, диагностику, URL-экспорт и контракты графа. Локальная фикстура предоставляет контролируемые HTTP-ответы; golden JSON фиксирует ожидания совместимости. Unit-тесты не подтверждают реальное поведение внешних сервисов или установку на всех платформах.

# RelayLab

CLI для проверки собственного TURN-сервера по UDP. В одном процессе создаются
клиенты A и B на разных сокетах. Они выделяют два relay, передают случайные данные
через coturn, проверяют byte-to-byte echo, выполняют Refresh и удаляют allocations.

## Требования

Python 3.12 или новее для скриптов и Docker Engine с Compose v2.
Сетевой CLI запускается в Linux-контейнере с Python 3.12.8. Эту же версию использует CI.
На macOS подходит Colima или Docker Desktop. Если ранее создан профиль Colima
`relaylab`, запустите `colima start relaylab` и выберите `docker context use colima-relaylab`.
Образы Docker скачиваются при первом запуске. Python-зависимости уже включены в проект.

## Запуск

Из корня исходного проекта:

```console
python3 tools/build.py
python3 tools/lab.py smoke
```

Сборщик проверяет SHA-256 зависимостей, выполняет unit-тесты и создаёт `dist/`.
Эквивалентная команда сборки - `make verify`. Команда `tools/lab.py smoke` сама
выполнит сборку, если готового пакета ещё нет, и поднимет локальный coturn.

Из распакованного готового пакета `RelayLab-1.0.0.zip`:

```console
python3 relaylab.pyz --help
python3 relaylab.pyz --dry-run
python3 tools/lab.py smoke
```

Сборка исходников и установка через pip для готового ZIP не требуются.
Для ручного запуска после `python3 tools/lab.py up`:

```console
docker compose run --rm cli --profile churn --rate 5 --payload-size 256 --output /reports/custom.json
```

`--help` описывает все параметры. Настройки проверяются до первой UDP-отправки.
`--dry-run` не отправляет UDP. Код завершения CLI: 0 - успех, 1 - провал,
2 - неверные параметры, 130 - остановка. Ctrl+C/SIGTERM в Linux-контейнере
останавливают новые операции и запускают ограниченную очистку.

## Проверки и отчёты

| Команда | Проверка |
|---|---|
| `python3 tools/lab.py smoke` | 2 цикла × 3 echo, Refresh и 4 delete |
| `python3 tools/lab.py negative` | Без permission - timeout. После настройки - точный echo |
| `python3 tools/lab.py stable` | Одна пара, 50 echo и Refresh обоих клиентов |
| `python3 tools/lab.py churn` | 10 циклов × 5 echo, Refresh и delete в каждом |
| `python3 tools/lab.py stop` | Контролируемая отмена через 3 с и cleanup |
| `python3 tools/lab.py experiments` | P1×3, P2×3, P3×1. Отдельный warm-up перед каждым |
| `python3 tools/lab.py down` | Остановка и удаление контейнеров стенда |

Новые JSON/CSV и диагностические логи появляются в `reports/`. При ошибке смотрите
`reports/*.log` и `reports/coturn.log`. После неподтверждённой очистки следующий
цикл не запускается. Не запускайте несколько экземпляров стенда параллельно.

Все payload имеют run/cycle/sequence/request ID и случайное тело. Только B
возвращает исходные байты, один раз на ID. A сравнивает каждый байт и не отвечает
на echo. Payload повторно не отправляется. Verified, timeout, mismatch, cancelled,
duplicate, foreign и late учитываются отдельно. JSON сохраняет IDs/hashes без сырых payload.

Echo RTT измеряется monotonic от фактической отправки A до сверенного ответа.
p50/p95 - nearest rank по verified, с явным n. Goodput = verified bytes / время
всего измеряемого запуска, включая setup/cleanup. UDP rate учитывает все отправки
A/B и повторы. Временная шкала отправок позволяет проверить отсутствие всплесков.
RTT включает ожидание limiter у B и не является чистой сетевой задержкой.

## Изоляция и протокол

Compose создаёт сеть `172.30.0.0/24` с `internal: true`, без публикации портов.
Coturn доступен только как `172.30.0.2:3478/udp`, relay-порты - 49160–49179.
DNS перед отправкой должен дать ровно этот IPv4. Приложение допускает только
relay второго собственного клиента. Произвольные серверы/peers и redirect запрещены.
Клиент с хоста не запускается: выделенные relay-порты доступны внутри Docker-сети.

| Ограничение | Значение |
|---|---|
| Клиенты | Одна последовательная пара. Server quotas - максимум 5 allocations |
| Общий темп A/B | 5 UDP/с по умолчанию, максимум 20, без всплесков |
| Бюджет | 900 обычных датаграмм и 100 зарезервированных для cleanup |
| Время | Новая работа ≤60 с, drain ≤40 с, cleanup суммарно ≤10 с, всего ≤110 с |
| Payload | 64–512 Б вместе с 45-байтным заголовком лаборатории |
| Пакет | `len(TURN) + 20 IPv4 + 8 UDP <= 1200` |

Credentials создаются локально в `.secrets/`. Конфигурация с ними - в `.runtime/`.
Обе папки исключены из Git, Docker build context и поставки. Realm - `relaylab.local`.
Профиль авторизации ограничен ASCII long-term credentials: MESSAGE-INTEGRITY
HMAC-SHA1 с MD5(username:realm:password). Первый 401 и ограниченный retry 438
получают новый transaction ID. UDP-повтор сохраняет прежний ID. Успехи и обычные
ошибки требуют валидную integrity. Challenge 401/438 может быть неподписанным.

Data plane - CreatePermission + Send/Data с обеих сторон. TURN permission
действует на IP, приложение дополнительно проверяет точный peer IP:port.
Delete подтверждается только проверенным Refresh(0) с нулевым lifetime или 437.
Иначе записываются `cleanup_unconfirmed` и последний серверный lifetime.
Закрытие сокета не считается доказательством удаления allocation.

Таймаут control-транзакции учебный: до 3 отправок с RTO 0,5/1/2 с вместо полного
RFC Rc=7. Не реализуются WebRTC/ICE, SCTP, TCP/TLS/DTLS, IPv6 и распределённая нагрузка.
У официального бинарника coturn есть файловая capability NET_BIND_SERVICE.
Compose сохраняет её в bounding set, отключая остальные capabilities.

## Сборка и CI

Исходники - в `src/`, тесты - в `tests/`, сборщик и запуск - в `tools/`.
В `vendor/wheels` закреплены aioice 0.10.2 (BSD-3-Clause), dnspython 2.9.2 (ISC)
и ifaddr 0.2.0 (MIT). Их контрольные суммы - в `vendor/hashes.json`.

GitHub Actions на push/PR выполняет unit/build, реальный Docker smoke и negative,
затем сохраняет ZIP и SHA-256. Второй job скачивает ZIP и запускает его в чистой
папке. Длительные эксперименты доступны через workflow_dispatch. Логи хранятся
30 дней, пакет - 90 дней. Доступ к private repo нужно дать проверяющему.

Источники: [RFC 8489](https://www.rfc-editor.org/rfc/rfc8489.html),
[RFC 8656](https://www.rfc-editor.org/rfc/rfc8656.html),
[aioice 0.10.2](https://github.com/aiortc/aioice/tree/0.10.2),
[coturn 4.6.3](https://github.com/coturn/coturn/blob/4.6.3/examples/etc/turnserver.conf).

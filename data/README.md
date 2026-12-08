# data/ — все данные проекта в одном месте

```
data/
├── subscriptions/   источники подписок (откуда берём прокси)
│   ├── sources.json            основной список источников
│   ├── sources_cp.json         источники CYBERPORTAL
│   ├── singbox_sources.yaml    источники singbox-harvest (категории ru / other)
│   ├── exclude_endpoints       список исключаемых эндпоинтов
│   └── sources_tg/            выгрузки Telegram-каналов
├── proxies/         сырые и промежуточные прокси (ещё не проверенные)
│   ├── links.txt              собранные ссылки (вход проверки)
│   ├── input_proxies.txt      входной пул для фильтрации по CIDR
│   ├── collected_raw          собранные конфиги до нормализации
│   ├── VLESS+Reality+XTLS     vless-конфиги из CYBERPORTAL
│   ├── tcp_cp                 tcp-префильтр CYBERPORTAL
│   ├── mtproto_input.txt      вход MTProto-проверки
│   ├── sub.txt / sub_ru.txt   base64-подписки (все / только RU)
│   ├── proxies_raw.txt       сырые прокси по одному на строку
│   ├── proxies_live.txt      прошедшие проверку до форматирования
│   ├── tcp_live_proxies.txt   живые TCP-прокси
│   └── http_socks_verified.txt  проверенные HTTP/SOCKS
└── verified/        проверенные результаты (то, что отдаём наружу)
    ├── available, available_ru, available(top100)          xray-проверка
    ├── available_all*, available_cp*, available_st*         варианты по источникам
    ├── merged_xray.txt, available_phase1_candidates         промежуточные пулы
    ├── mtproto, mtproto(top100)                             MTProto
    ├── hysteria*, white-list_available(top100)              hysteria / whitelist
    ├── subscriptions_live/other/ru/top.txt                  singbox-harvest
    ├── singbox_report.json, singbox_source_stats.json       отчёт harvest
    ├── live.txt, other.txt, ru.txt, top.txt, fastest.txt    прогон на NL-сервере
    ├── live_speed.csv                                      замеры скорости
    ├── run_meta.json, summary.json                          метаданные прогона
    └── working-proxies*.txt, verified-exits.txt, live133.txt  архив
```

## Правило

- Новые данные кладём только сюда: источники — в `subscriptions/`, непроверенное — в `proxies/`, прошедшее проверку — в `verified/`, служебное состояние — в `state/`.
- Публичные URL для потребителей (MiHomo, бот) собираются из `verified/`, например:
  `https://raw.githubusercontent.com/elanski/proxy-preflight/main/data/verified/available(top100)`.

# data/ — все данные проекта в одном месте

```
data/
├── subscriptions/   источники подписок (откуда берём прокси)
│   ├── sources.json            основной список источников
│   ├── sources_cp.json         источники CYBERPORTAL
│   ├── singbox_sources.yaml    источники singbox-harvest (категории ru / other)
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
└── verified/        проверенные результаты
    ├── live.txt, other.txt, ru.txt, top.txt, fastest.txt  списки по категориям
    ├── live_speed.csv         замеры скорости
    ├── run_meta.json, summary.json  метаданные прогона
    ├── working-proxies*.txt   старые рабочие списки (архив)
    ├── verified-exits.txt     выходные IP проверенных узлов
    └── live133.txt            архив
```

## Что осталось на месте (публичные экспорты)

Эти пути отдаются наружу (роутер MiHomo, бот, подписки), поэтому они не перенесены:

- `configs/available`, `configs/available_ru`, `configs/available(top100)` и остальные `configs/available_*`
- `configs/mtproto`, `configs/mtproto(top100)`
- `singbox-harvest/out/subscriptions_*.txt`

Их консолидация в `data/verified/` возможна отдельным шагом, когда будут обновлены внешние потребители.

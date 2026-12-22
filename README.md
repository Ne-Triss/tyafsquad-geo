# Geo Lite

Облегчённые файлы GeoSite и GeoIP для Xray. Источник данных — [runetfreedom/russia-v2ray-rules-dat](https://github.com/runetfreedom/russia-v2ray-rules-dat), ветка release. Лицензия GPL-3.0, см. LICENSE. В этой версии отобраны только перечисленные ниже категории. Внутренние записи категорий копируются без изменений.

- GeoSite — private, ru-available-only-inside, category-ads-and-telemetry, youtube, tiktok, telegram, discord, whatsapp, category-ai-!cn, ru-blocked.
- GeoIP — private, ru, telegram, ru-blocked.

Готовые файлы лежат в [dist](dist/). Для каждого .dat есть соседний файл .sha256 из 64 символов без имени файла и перевода строки.

## Обновление

GitHub Actions запускает сборку в 00:23, 06:23, 12:23 и 18:23 UTC. Для ручной сборки выберите Actions → Geo Lite → Run workflow на основной ветке. У GITHUB_TOKEN должно быть право contents: write, а основная ветка должна разрешать запись боту.

Каждый запуск получает оба файла из одной ревизии, проверяет их SHA-256 по файлам .sha256sum источника, наличие и заполненность категорий и размер результата. В журнале сохраняется идентификатор исходной ревизии. Если сборка не удалась, предыдущая публикация остаётся доступной. При отсутствии изменений новый коммит не создаётся.

Для локальной сборки из корня репозитория запустите `node build.mjs` с Node.js 22 или новее и curl. Для офлайн-сборки используйте `node build.mjs INPUT OUTPUT`. В INPUT положите rev.txt с SHA коммита, geoip.dat, geosite.dat и соответствующие .dat.sha256sum из этой ревизии.

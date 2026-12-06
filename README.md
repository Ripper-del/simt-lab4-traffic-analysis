# ЛР4. Аналіз мережевого трафіку (DNS, TCP, HTTP) і діагностика вебпроксі

Запис трафіку проєкту ЛР1 у мережевому просторі контейнерів і аналіз фільтрами Wireshark (tshark).

## Запуск (потрібен запущений проєкт ЛР1 у сусідній папці `../LR1`)
    ./capture.sh      # normal, database, failure, recovered.pcap + журнал nginx і зміна конфігурації
    ./analyze.sh      # фільтри tshark -> evidence/
    python build_report.py

Шлях до ЛР1 можна змінити змінною `LR1_DIR`. Наприкінці `capture.sh` відновлює справну конфігурацію nginx.

## Склад
- `pcap/` — normal.pcap (проксі), database.pcap (БД), failure.pcap (неправильний порт), recovered.pcap (відновлення).
- `config/` — nginx.conf.orig, nginx.conf.broken, зміни «було → стало» (*.diff).
- `logs/nginx-failure.log` — журнал nginx під час помилки.
- `evidence/` — виводи команд, `report/` — звіт (PDF, DOCX).

tcpdump, tshark і dig беруться з образу `nicolaka/netshoot`, зафіксованого за дайджестом.

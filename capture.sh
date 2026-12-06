#!/usr/bin/env bash
# ЛР4: запис трафіку проєкту ЛР1 (normal, database, failure, recovered) та збір журналів
set -euo pipefail
cd "$(dirname "$0")"
LR1=${LR1_DIR:-../LR1}
# образ з tcpdump, tshark і dig, зафіксований за дайджестом
NETSHOOT=nicolaka/netshoot@sha256:b09d9b21381f47a79b3cbcb30da25266dc17186ea00ae65e99fdc51396f48e70
URL=http://127.0.0.1:8080/
mkdir -p pcap config logs evidence
E=evidence

# виконання команди в мережевому просторі контейнера (як у ЛР1, через nsenter)
nsrun() { local pid; pid=$(docker inspect -f '{{.State.Pid}}' "$1"); shift; docker run --rm --privileged --pid=host "$NETSHOOT" nsenter -t "$pid" -n "$@"; }
# старт tcpdump у мережевому просторі контейнера у фоні
cap_start() { local pid; pid=$(docker inspect -f '{{.State.Pid}}' "$1"); docker run -d --name "cap-$1" --privileged --pid=host -v "$PWD/pcap:/cap" "$NETSHOOT" nsenter -t "$pid" -n tcpdump -i any -U -Z root -w "/cap/$2" >/dev/null; sleep 2; }
# зупинка tcpdump (SIGTERM, файл дописується)
cap_stop() { sleep 1; docker stop "cap-$1" >/dev/null; docker logs "cap-$1" 2>&1 | tail -2; docker rm "cap-$1" >/dev/null; }
# запис команди та її виводу у файл evidence
run() { local f="$E/$1.txt"; shift; { echo "\$ $*"; ( eval "$@" ) 2>&1; } > "$f"; }
# заміна вмісту nginx.conf зі збереженням inode (файл змонтовано в контейнер)
put_conf() { cat "$1" > "$LR1/nginx.conf"; }

docker rm -f cap-proxy cap-db >/dev/null 2>&1 || true
docker pull -q "$NETSHOOT" >/dev/null
(cd "$LR1" && docker compose up -d --wait >/dev/null 2>&1)
rm -f pcap/*.pcap

# 1. перевірка проєкту ЛР1
run 01-env "sw_vers | head -2; docker version --format 'Docker Engine {{.Server.Version}}'; docker compose version; docker run --rm $NETSHOOT sh -c 'tshark --version | head -1; tcpdump --version 2>&1 | head -1'"
run 02-lr1 "cd $LR1 && docker compose ps --format 'table {{.Service}}\t{{.Name}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'; for c in proxy lab1-app-1 db; do docker inspect -f '{{.Name}} {{range \$n,\$v := .NetworkSettings.Networks}}{{\$n}}={{\$v.IPAddress}} {{end}}' \$c; done; grep -n 'proxy_pass\|set \$upstream\|resolver' nginx.conf; grep -n 'incr' app/app.py"
run 03-listen "echo '--- app (lab1-app-1)'; nsrun lab1-app-1 ss -tln; echo '--- db'; nsrun db ss -tln; echo '--- proxy'; nsrun proxy ss -tln"

# 2. normal.pcap: запис у проксі, DNS-запит і HTTP-запит
cap_start proxy normal.pcap
run 04-dig "nsrun proxy dig @127.0.0.11 app"
run 05-curl-normal "date -u +%H:%M:%S; curl -i -s $URL"
cap_stop proxy > logs/tcpdump-normal.txt

# 3. database.pcap: запис у БД, той самий HTTP-запит
cap_start db database.pcap
run 06-curl-db "date -u +%H:%M:%S; curl -i -s $URL; echo; docker exec db redis-cli GET lab:hits"
cap_stop db > logs/tcpdump-database.txt

# 4. помилка: неправильний порт застосунку в Nginx
cp "$LR1/nginx.conf" config/nginx.conf.orig
sed 's#http://app:8000#http://app:8080#' config/nginx.conf.orig > config/nginx.conf.broken
diff -u --label 'nginx.conf (було)' --label 'nginx.conf (стало, помилка)' config/nginx.conf.orig config/nginx.conf.broken > config/change-broken.diff || true
put_conf config/nginx.conf.broken
run 07-reload-broken "docker exec proxy nginx -t; docker exec proxy nginx -s reload; docker exec proxy grep -n 'set \$upstream' /etc/nginx/conf.d/default.conf"
sleep 1
T0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
cap_start proxy failure.pcap
run 08-curl-failure "date -u +%H:%M:%S; curl -i -s $URL"
cap_stop proxy > logs/tcpdump-failure.txt
(cd "$LR1" && docker compose logs --no-log-prefix --since "$T0" proxy) > logs/nginx-failure.log 2>&1
run 09-nginx-log "cat logs/nginx-failure.log"

# 5. відновлення правильного порту
put_conf config/nginx.conf.orig
diff -u --label 'nginx.conf (помилка)' --label 'nginx.conf (відновлено)' config/nginx.conf.broken config/nginx.conf.orig > config/change-recovered.diff || true
run 10-reload-fixed "docker exec proxy nginx -t; docker exec proxy nginx -s reload; docker exec proxy grep -n 'set \$upstream' /etc/nginx/conf.d/default.conf; cmp $LR1/nginx.conf config/nginx.conf.orig && echo 'конфігурацію відновлено'"
sleep 1
cap_start proxy recovered.pcap
run 11-curl-recovered "date -u +%H:%M:%S; curl -i -s $URL"
cap_stop proxy > logs/tcpdump-recovered.txt
run 12-pcaps "ls -l pcap | awk 'NR>1 {print \$5, \$9}'; cat logs/tcpdump-*.txt"
echo "Готово: pcap/, config/, logs/, evidence/"

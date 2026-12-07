#!/usr/bin/env bash
# ЛР4: аналіз PCAP фільтрами Wireshark (tshark) з записом результатів у evidence/
set -euo pipefail
cd "$(dirname "$0")"
NETSHOOT=nicolaka/netshoot@sha256:b09d9b21381f47a79b3cbcb30da25266dc17186ea00ae65e99fdc51396f48e70
E=evidence
# tshark з образу netshoot, PCAP монтуються лише для читання
ts() { docker run --rm -v "$PWD/pcap:/cap:ro" "$NETSHOOT" tshark "$@" 2>/dev/null; }
# коротка таблиця пакетів: номер, час, адреси, порти, потік, протокол, опис
LIST=(-T fields -E separator="|" -e frame.number -e ip.src -e tcp.srcport -e udp.srcport -e ip.dst -e tcp.dstport -e udp.dstport -e tcp.stream -e _ws.col.Protocol -e _ws.col.Info)
# запис фільтра та результату у файл evidence
show() { local f="$E/$1.txt" file=$2 filt=$3; shift 3; { echo "\$ tshark -r $file -Y '$filt'"; ts -r "/cap/$file" -Y "$filt" "$@" | sed -E "s/ TSval=[0-9]+ TSecr=[0-9]+//; s/\|/ | /g"; } > "$f"; }

# загальні відомості про записи
{ for f in normal database failure recovered; do echo "\$ capinfos -c -u $f.pcap"; docker run --rm -v "$PWD/pcap:/cap:ro" "$NETSHOOT" capinfos -c -u -a -e "/cap/$f.pcap" | tail -n +2; done; } > $E/20-capinfos.txt

# DNS: запит і відповідь з однаковим Transaction ID
show 21-dns normal.pcap 'dns' -T fields -E separator="|" -e frame.number -e ip.src -e udp.srcport -e ip.dst -e udp.dstport -e dns.id -e dns.flags.response -e dns.qry.name -e dns.qry.type -e dns.a
# TCP handshake: SYN і SYN/ACK
show 22-syn normal.pcap 'tcp.flags.syn == 1' "${LIST[@]}"
show 23-stream0 normal.pcap 'tcp.stream eq 0' "${LIST[@]}"
show 24-stream1 normal.pcap 'tcp.stream eq 1' "${LIST[@]}"
# таблиця TCP-з'єднань обох записів
{ echo "\$ tshark -r normal.pcap -q -z conv,tcp"; ts -r /cap/normal.pcap -q -z conv,tcp; echo "\$ tshark -r database.pcap -q -z conv,tcp"; ts -r /cap/database.pcap -q -z conv,tcp; } > $E/25-conv.txt
# HTTP-запити та відповіді на двох ділянках
show 26-http normal.pcap 'http.request || http.response' -T fields -E separator="|" -e frame.number -e tcp.stream -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport -e http.request.method -e http.request.uri -e http.request.version -e http.response.code -e http.request_in
# обмін з Redis
show 27-redis database.pcap 'tcp.port == 6379' "${LIST[@]}"
show 28-resp database.pcap 'resp && ip.addr == 172.28.2.3' -T fields -E separator="|" -e frame.number -e tcp.stream -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport -e _ws.col.Info
{ echo "\$ tshark -r database.pcap -q -z follow,tcp,ascii,0"; ts -r /cap/database.pcap -q -z follow,tcp,ascii,0; } > $E/29-follow.txt
# помилка: 502 клієнту і RST від застосунку
show 30-failure failure.pcap 'http.request || http.response || tcp.flags.syn == 1 || tcp.flags.reset == 1 || dns.a' "${LIST[@]}"
show 31-rst failure.pcap 'tcp.flags.reset == 1' "${LIST[@]}"
show 32-502 failure.pcap 'http.response.code == 502' -T fields -E separator="|" -e frame.number -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport -e http.response.code -e http.response.phrase
# відновлення
show 33-recovered recovered.pcap 'http.request || http.response || tcp.flags.syn == 1 || tcp.flags.reset == 1' "${LIST[@]}"
# порівняння трьох станів одним запитом
{ for f in normal failure recovered; do echo "=== $f.pcap"; ts -r "/cap/$f.pcap" -Y 'http.response || tcp.flags.reset == 1 || (tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport != 80)' "${LIST[@]}" | sed -E "s/ TSval=[0-9]+ TSecr=[0-9]+//; s/\|/ | /g"; done; } > $E/34-compare.txt
echo "Готово: $(ls $E | wc -l) файлів у $E/"

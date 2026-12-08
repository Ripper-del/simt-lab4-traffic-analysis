"""Формує звіт ЛР4 (PDF + DOCX) з файлів evidence/."""
import os
import re
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "common"))
from report_lib import Report

E = "evidence/"
AUTHOR = os.environ.get("LAB_AUTHOR", "Прізвище_Ім'я")
GROUP = os.environ.get("LAB_GROUP", "ІО-00")
r = Report(4, "Аналіз мережевого трафіку. Дослідження DNS, TCP та HTTP у контейнерній мережі та діагностика несправностей вебпроксі",
           AUTHOR, GROUP, "асистент кафедри ОТ Костянтин ГРІЩЕНКО", "report")


def rows(name):
    """Рядки таблиці tshark (поля через « | ») без рядка команди."""
    out = []
    for ln in open(E + name + ".txt", encoding="utf-8").read().splitlines()[1:]:
        if " | " in ln:
            out.append([c.strip() for c in ln.split(" | ")])
    return out


def find(rs, col, pattern):
    """Перший рядок, у якому колонка col містить pattern."""
    return next(x for x in rs if re.search(pattern, x[col]))


# значення з виводу tshark, щоб звіт збігався з PCAP
dns = rows("21-dns")
dq = find(dns, 7, "app") if dns[0][6] == "False" else dns[0]
da = next(x for x in dns if x[5] == dq[5] and x[6] == "True")
syn = rows("22-syn")
c_syn, c_synack = syn[0], syn[1]
s0 = rows("23-stream0")
c_ack = next(x for x in s0 if "[ACK]" in x[9] and "Seq=1 Ack=1" in x[9])
p_syn, p_synack = syn[2], syn[3]
s1 = rows("24-stream1")
p_ack = next(x for x in s1 if "[ACK]" in x[9] and "Seq=1 Ack=1" in x[9])
http = rows("26-http")
req_c = next(x for x in http if x[1] == c_syn[7] and x[6])
req_p = next(x for x in http if x[1] == p_syn[7] and x[6])
resp_p = next(x for x in http if x[1] == p_syn[7] and x[9])
resp_c = next(x for x in http if x[1] == c_syn[7] and x[9])
resp = rows("28-resp")
incr = find(resp, 6, "INCR")
incr_r = resp[resp.index(incr) + 1]
ping = find(resp, 6, "PING")
fail = rows("30-failure")
f_syn = find(fail, 9, r"\[SYN\]") if fail[0][5] != "80" else next(x for x in fail if x[5] not in ("80", "") and "[SYN]" in x[9])
f_rst = rows("31-rst")[0]
f_502 = rows("32-502")[0]
f_req = find(fail, 9, "GET")
rec = rows("33-recovered")
r_syn = next(x for x in rec if x[5] == "8000" and "[SYN]" in x[9])
r_synack = next(x for x in rec if x[2] == "8000" and "SYN, ACK" in x[9])
r_resp_p = next(x for x in rec if x[2] == "8000" and "200" in x[9])
r_resp_c = next(x for x in rec if x[2] == "80" and "200" in x[9])
r_req = find(rec, 9, "GET / HTTP/1.1")
hits = re.search(r'"hits":(\d+)', open(E + "06-curl-db.txt", encoding="utf-8").read()).group(1)

r.h1("1. Мета і завдання лабораторної роботи")
r.p("Мета: набути практичних навичок запису мережевого трафіку контейнеризованого застосунку та його аналізу у Wireshark; дослідити "
    "визначення адреси сервісу через DNS, встановлення TCP-з'єднання та обмін HTTP-запитами й відповідями.")
r.p("Завдання (високий рівень): записати трафік проєкту ЛР1 у мережевому просторі проксі (normal.pcap) та БД (database.pcap), знайти DNS-запит і "
    "відповідь, TCP handshake, HTTP-обмін на ділянках «клієнт → проксі» і «проксі → застосунок» та команду Redis; відтворити помилку неправильного "
    "порту застосунку в Nginx (failure.pcap), визначити причину за пакетами та журналом і підтвердити відновлення (recovered.pcap).")

r.h1("2. Результати виконання")
r.h2("2.1. Середовище, проєкт ЛР1 та точки запису")
r.step("Версії інструментів", "sw_vers; docker version; docker compose version; tshark --version; tcpdump --version", E + "01-env.txt",
       "Роботу виконано на Docker Desktop (Linux VM) з Docker Engine 28.5.2; tcpdump і tshark (Wireshark 4.6.6) взято з образу nicolaka/netshoot, "
       "зафіксованого за дайджестом, тому інструменти однакові при кожному запуску.")
r.step("Сервіси, адреси та операція з Redis", "docker compose ps; docker inspect ...; grep proxy_pass nginx.conf; grep incr app.py", E + "02-lr1.txt",
       "Проксі — proxy (nginx:1.27-alpine), застосунок — app (контейнер lab1-app-1), БД — db (redis:7-alpine); до проксі звертаємось через порт хоста 8080. "
       "Обробник GET / виконує db.incr(\"lab:hits\"), тобто кожен HTTP-запит збільшує лічильник у Redis.")
r.step("Порти, які фактично слухають сервіси", "nsenter -t <PID> -n ss -tln (для app, db, proxy)", E + "03-listen.txt",
       "Застосунок слухає лише 0.0.0.0:8000, Redis — 6379, nginx — 80. Додатково кожен контейнер має слухач на 127.0.0.11:<випадковий порт> — це "
       "вбудований DNS Docker, на який iptables у просторі контейнера перенаправляє запити до 127.0.0.11:53.")
r.img(E + "topology.png", "Рисунок 1 — Стенд ЛР1 і точки запису трафіку", 16)
r.p("Записи виконано командою tcpdump -i any у мережевому просторі контейнерів. На Docker Desktop контейнери працюють у Linux VM, тому PID "
    "контейнера береться з docker inspect, а tcpdump запускається через nsenter -t <PID> -n з привілейованого контейнера з --pid=host. "
    "Це той самий прийом, що й у ЛР1: процес отримує мережевий простір контейнера, а бінарні файли tcpdump беруться з образу netshoot.")
r.code("PID=$(docker inspect -f '{{.State.Pid}}' proxy)\n"
       "docker run -d --name cap-proxy --privileged --pid=host -v $PWD/pcap:/cap netshoot \\\n"
       "    nsenter -t $PID -n tcpdump -i any -U -Z root -w /cap/normal.pcap\n"
       "nsenter -t $PID -n dig @127.0.0.11 app      # DNS-запит з простору проксі\n"
       "curl -i http://127.0.0.1:8080/               # HTTP-запит через проксі з хоста\n"
       "docker stop cap-proxy                        # tcpdump дописує файл і завершується",
       "Команди запису normal.pcap (повний сценарій — capture.sh)")
r.step("Запис normal.pcap: DNS-запит з простору проксі", "nsenter -t <PID proxy> -n dig @127.0.0.11 app", E + "04-dig.txt",
       "Вбудований DNS Docker повернув запис типу A: app → 172.28.1.2, що збігається з адресою lab1-app-1 у мережі lab1-frontend.")
r.step("Запис normal.pcap: HTTP-запит через проксі", "curl -i http://127.0.0.1:8080/", E + "05-curl-normal.txt",
       "Відповідь 200 OK від nginx з JSON застосунку: запит пройшов proxy → app → db.")
r.step("Запис database.pcap: повторний HTTP-запит (точка запису — БД)", "curl -i http://127.0.0.1:8080/; redis-cli GET lab:hits", E + "06-curl-db.txt",
       f"Під час запису в просторі db отримано 200 OK з hits={hits}; значення ключа lab:hits у Redis таке саме, тобто запит змінив дані в БД.")
r.step("Загальні відомості про записи", "capinfos -c -u -a -e *.pcap", E + "20-capinfos.txt",
       "Усі чотири файли непорожні; кожен охоплює один навчальний запит, тому номери пакетів нижче легко перевірити у Wireshark.")

r.h2("2.2. DNS: запит і відповідь")
r.step("Фільтр dns у normal.pcap", "tshark -r normal.pcap -Y 'dns' (поля: номер, адреси, порти, Transaction ID, відповідь, ім'я, тип, A)", E + "21-dns.txt",
       f"Пакет {dq[0]} — запит A для імені app з Transaction ID {dq[5]} (від dig), пакет {da[0]} — відповідь з тим самим ID і адресою {da[9]}. "
       "Пакети далі — запити A та AAAA від самого nginx під час обробки HTTP-запиту (resolver 127.0.0.11 valid=2s): A повертає ту саму адресу, "
       "AAAA — порожня, бо IPv6 у мережі не ввімкнено.")
r.table(["Пакет", "Напрям", "Transaction ID", "Ім'я / тип", "Результат"],
        [[dq[0], f"{dq[1]}:{dq[2]} → 127.0.0.11:53", dq[5], "app / A", "запит"],
         [da[0], f"127.0.0.11:53 → {da[3]}:{da[4]}", da[5], "app / A", da[9]]], [1.6, 5.2, 2.6, 2.6, 3.0])
r.p(f"Перевірка належності адреси: за docker inspect контейнер lab1-app-1 має в lab1-frontend адресу {da[9]}; у normal.pcap проксі відкриває TCP-з'єднання "
    f"саме на {da[9]}:8000 (пакет {p_syn[0]}). У пакеті запиту порт призначення відображається як {dq[4]}, а не 53: tcpdump бачить пакет після "
    "DNAT, яким Docker перенаправляє 127.0.0.11:53 на внутрішній порт свого DNS-сервера; у відповіді вихідний порт знову 53.")

r.h2("2.3. TCP: встановлення з'єднань")
r.step("Фільтр tcp.flags.syn == 1 у normal.pcap", "tshark -r normal.pcap -Y 'tcp.flags.syn == 1'", E + "22-syn.txt",
       "Видно два нових з'єднання: клієнт → проксі (порт 80) і проксі → застосунок (порт 8000). Для кожного є пара SYN і SYN/ACK; третій пакет "
       "(ACK) показано у фільтрах tcp.stream нижче.")
r.step("Потік клієнт → проксі", f"tshark -r normal.pcap -Y 'tcp.stream eq {c_syn[7]}'", E + "23-stream0.txt",
       f"Handshake: SYN {c_syn[0]} → SYN/ACK {c_synack[0]} → ACK {c_ack[0]}; далі GET / і відповідь 200, після чого клієнт закриває з'єднання FIN.", 14)
r.step("Потік проксі → застосунок", f"tshark -r normal.pcap -Y 'tcp.stream eq {p_syn[7]}'", E + "24-stream1.txt",
       f"Handshake: SYN {p_syn[0]} → SYN/ACK {p_synack[0]} → ACK {p_ack[0]}. Nginx відкриває до застосунку окреме з'єднання з власного порту "
       f"{p_syn[2]} і звертається за HTTP/1.0, тому після відповіді застосунок одразу закриває з'єднання (FIN).", 14)
r.step("Таблиця TCP-розмов", "tshark -q -z conv,tcp (normal.pcap, database.pcap)", E + "25-conv.txt",
       "У database.pcap з'єднання застосунку з Redis 172.28.2.3:59276 ↔ 172.28.2.2:6379 почалось до запису (немає SYN): redis-py тримає "
       "постійне з'єднання в пулі, тож повторний handshake не потрібен. З'єднання з 127.0.0.1 — це перевірка healthcheck (redis-cli ping) і контрольний "
       "redis-cli GET, вони не належать до маршруту запиту.", 20)
r.table(["Ділянка", "PCAP", "Клієнт (IP:порт)", "Сервер (IP:порт)", "tcp.stream", "Роль"],
        [["клієнт → проксі", "normal.pcap", f"{c_syn[1]}:{c_syn[2]}", f"{c_syn[4]}:{c_syn[5]}", c_syn[7], "запит користувача до опублікованого порту"],
         ["проксі → застосунок", "normal.pcap", f"{p_syn[1]}:{p_syn[2]}", f"{p_syn[4]}:{p_syn[5]}", p_syn[7], "nginx передає запит застосунку"],
         ["застосунок → БД", "database.pcap", f"{incr[2]}:{incr[3]}", f"{incr[4]}:{incr[5]}", incr[1], "застосунок виконує команду Redis"]],
        [2.6, 2.3, 3.2, 3.0, 1.5, 3.4])
r.p("Клієнтом для проксі є адреса 192.168.65.1 — це шлюз Docker Desktop, через який перенаправляється опублікований порт 8080 хоста macOS. "
    "Три з'єднання утворюють ланцюжок: кожна ланка відкриває своє TCP-з'єднання до наступної, тому відповідь повертається у зворотному порядку.")

r.h2("2.4. HTTP: запит і відповідь на обох ділянках")
r.step("Фільтр http.request || http.response", "tshark -r normal.pcap -Y 'http.request || http.response' (номер, потік, адреси, метод, URI, версія, код, пакет запиту)", E + "26-http.txt",
       "На кожній ділянці є запит GET / і відповідь 200; поле http.request_in у відповіді вказує номер пакета відповідного запиту.")
r.table(["Ділянка", "Пакет запиту", "Метод / URI", "Пакет відповіді", "Код"],
        [["клієнт → проксі", req_c[0], f"{req_c[6]} {req_c[7]} ({req_c[8]})", resp_c[0], resp_c[9]],
         ["проксі → застосунок", req_p[0], f"{req_p[6]} {req_p[7]} ({req_p[8]})", resp_p[0], resp_p[9]]], [3.4, 2.4, 4.4, 2.6, 1.6])
r.p(f"Проходження запиту: клієнт надсилає GET / (пакет {req_c[0]}); nginx визначає адресу app через DNS, відкриває з'єднання до {p_syn[4]}:8000 і "
    f"пересилає той самий запит (пакет {req_p[0]}, HTTP/1.0). Застосунок відповідає 200 з JSON (пакет {resp_p[0]}), nginx закриває з'єднання з застосунком "
    f"і повертає відповідь клієнту в його з'єднанні (пакет {resp_c[0]}, HTTP/1.1).")

r.h2("2.5. Команда Redis")
r.step("Фільтр tcp.port == 6379 у database.pcap", "tshark -r database.pcap -Y 'tcp.port == 6379'", E + "27-redis.txt",
       "Тут видно і обмін застосунку з Redis (потік 0), і локальні з'єднання з 127.0.0.1 (healthcheck і redis-cli).", 16)
r.step("Фільтр resp для адреси застосунку", "tshark -r database.pcap -Y 'resp && ip.addr == 172.28.2.3'", E + "28-resp.txt",
       f"Пакет {incr[0]} — команда застосунку {incr[6].replace('Request: ', '')}, пакет {incr_r[0]} — відповідь Redis "
       f"{incr_r[6].replace('Response: ', '')}. Пара PING/PONG (пакети {ping[0]}–{int(ping[0]) + 1}) — перевірка /health з healthcheck застосунку.")
r.step("Follow → TCP Stream", f"tshark -r database.pcap -q -z follow,tcp,ascii,{incr[1]}", E + "29-follow.txt",
       "У форматі RESP команда — масив *3 з трьох рядків: INCRBY, ключ lab:hits і крок 1; відповідь Redis — ціле число :" + incr_r[6].replace("Response: ", "") + ".", 40)
r.code('@app.get("/")\ndef index():\n    try:\n        # кожен запит збільшує лічильник у Redis\n        hits = db.incr("lab:hits")\n'
       '        return jsonify(hits=hits, instance=socket.gethostname())', "Фрагмент обробника HTTP у app.py")
r.p(f"Зв'язок з HTTP: db.incr(\"lab:hits\") у redis-py надсилає INCRBY lab:hits 1, Redis повертає нове значення {incr_r[6].replace('Response: ', '')}, і "
    f"застосунок кладе його в поле hits відповіді. curl під час запису database.pcap отримав саме hits={hits}.")

r.h2("2.6. Додаткове завдання: неправильний порт застосунку в Nginx")
r.code(open("config/change-broken.diff", encoding="utf-8").read(), "Зміна конфігурації «було → стало» (помилка)")
r.step("Перевірка та застосування зміненої конфігурації", "docker exec proxy nginx -t; docker exec proxy nginx -s reload", E + "07-reload-broken.txt",
       "Синтаксис коректний, тому nginx -t не бачить помилки: неправильний порт виявиться лише під час обробки запиту.")
r.step("HTTP-запит під час запису failure.pcap", "curl -i http://127.0.0.1:8080/", E + "08-curl-failure.txt",
       "Клієнт отримав 502 Bad Gateway від nginx: проксі доступний, але не зміг отримати відповідь від застосунку.")
r.step("Журнал Nginx за час запиту", "docker compose logs --since <час> proxy", E + "09-nginx-log.txt",
       "Nginx повідомляє connect() failed (111: Connection refused) до upstream http://172.28.1.2:8080/ — адреса застосунку правильна, порт ні.")
r.step("Пакети помилки у failure.pcap", "tshark -r failure.pcap -Y 'http.request || http.response || tcp.flags.syn == 1 || tcp.flags.reset == 1 || dns.a'", E + "30-failure.txt",
       f"Клієнт успішно встановив з'єднання з проксі й надіслав GET (пакет {f_req[0]}). DNS дав правильну адресу app, проксі надіслав SYN на "
       f"{f_syn[4]}:{f_syn[5]} (пакет {f_syn[0]}), а застосунок відповів RST/ACK (пакет {f_rst[0]}): на цьому порту немає слухача. "
       f"Після цього nginx повернув клієнту 502 (пакет {f_502[0]}).")
r.step("Фільтри tcp.flags.reset == 1 та http.response.code == 502", "tshark -r failure.pcap -Y 'tcp.flags.reset == 1'; -Y 'http.response.code == 502'", E + "31-rst.txt",
       "RST надіслав сам контейнер застосунку з порту 8080, тобто вузол доступний, але порт закритий.")
r.table(["Джерело даних", "Порт застосунку", "Що показує"],
        [["failure.pcap", f"{f_syn[5]} (SYN {f_syn[0]} → RST/ACK {f_rst[0]})", "проксі звертався на 8080, відповідь — скидання з'єднання"],
         ["журнал nginx", "8080 (upstream http://172.28.1.2:8080/)", "connect() failed (111: Connection refused)"],
         ["ss -tln в app", "8000 (0.0.0.0:8000)", "gunicorn слухає лише 8000"],
         ["помилковий рядок", "set $upstream http://app:8080;", "у конфігурації вказано не той порт"]], [3.2, 5.6, 6.0])
r.p("Висновок про причину: клієнт зміг звернутися до проксі, бо nginx слухає порт 80 і порт 8080 хоста опубліковано. Проксі не зміг передати запит, "
    "бо в рядку set $upstream вказано порт 8080, а застосунок слухає 8000; ядро контейнера застосунку відповідає на SYN до закритого порту RST/ACK. "
    "Код 502 лише означає, що проксі не отримав коректної відповіді від upstream; причину встановлено за пакетами SYN/RST, журналом nginx і фактичним портом.")

r.h2("2.7. Відновлення та порівняння станів")
r.code(open("config/change-recovered.diff", encoding="utf-8").read(), "Зміна конфігурації «було → стало» (відновлення)")
r.step("Перевірка й застосування відновленої конфігурації", "docker exec proxy nginx -t; nginx -s reload; cmp nginx.conf nginx.conf.orig", E + "10-reload-fixed.txt",
       "Відновлено рядок з портом 8000; файл збігається зі збереженою справною копією config/nginx.conf.orig.")
r.step("Запит під час запису recovered.pcap", "curl -i http://127.0.0.1:8080/", E + "11-curl-recovered.txt",
       "Відповідь знову 200 OK, лічильник зріс — ланцюжок proxy → app → db працює.")
r.step("Пакети відновлення", "tshark -r recovered.pcap -Y 'http.request || http.response || tcp.flags.syn == 1 || tcp.flags.reset == 1'", E + "33-recovered.txt",
       f"Проксі надсилає SYN на {r_syn[4]}:{r_syn[5]} (пакет {r_syn[0]}) і отримує SYN/ACK (пакет {r_synack[0]}), застосунок відповідає 200 "
       f"(пакет {r_resp_p[0]}), клієнт отримує 200 (пакет {r_resp_c[0]}); пакетів RST немає.")
r.table(["Стан", "PCAP", "Підключення проксі до app", "Відповідь клієнту"],
        [["справна конфігурація", "normal.pcap", f"SYN {p_syn[0]} → SYN/ACK {p_synack[0]} на :8000", f"200 OK (пакет {resp_c[0]})"],
         ["помилка порту", "failure.pcap", f"SYN {f_syn[0]} → RST/ACK {f_rst[0]} на :8080", f"502 Bad Gateway (пакет {f_502[0]})"],
         ["відновлення", "recovered.pcap", f"SYN {r_syn[0]} → SYN/ACK {r_synack[0]} на :8000", f"200 OK (пакет {r_resp_c[0]})"]], [3.4, 2.8, 5.0, 3.6])
r.step("Зведення трьох станів одним фільтром", "tshark -Y 'http.response || tcp.flags.reset == 1 || (SYN до upstream)' для трьох PCAP", E + "34-compare.txt",
       "У справному та відновленому станах проксі встановлює з'єднання з :8000 і отримує 200; у стані помилки — SYN на :8080 і RST/ACK, після чого 502.")

r.h2("2.8. Файли, що додаються")
r.bullets(["pcap/normal.pcap, pcap/database.pcap, pcap/failure.pcap, pcap/recovered.pcap;",
           "config/nginx.conf.orig — справна конфігурація, config/nginx.conf.broken — конфігурація з помилкою;",
           "config/change-broken.diff, config/change-recovered.diff — зміна «було → стало»;",
           "logs/nginx-failure.log — фрагмент журналу Nginx;",
           "capture.sh — запис трафіку, analyze.sh — фільтри tshark, evidence/ — виводи команд."])

r.h1("3. Висновки")
r.p("Запис у мережевому просторі проксі показав повний шлях запиту: DNS-запит до вбудованого сервера 127.0.0.11, два окремих TCP-з'єднання (клієнт → проксі "
    "та проксі → застосунок) і HTTP-обмін на кожній ділянці, причому nginx звертається до застосунку за HTTP/1.0 і закриває з'єднання після відповіді. "
    "Запис у просторі БД показав команду INCRBY lab:hits 1 у протоколі RESP, відповідь якої збігається з полем hits у HTTP-відповіді.")
r.p("Дослід з неправильним портом показав, що код 502 сам по собі не визначає причину: проксі працював, DNS повертав правильну адресу, а збій видно "
    "лише на ділянці проксі → застосунок як SYN на закритий порт і RST/ACK у відповідь. Журнал nginx, порт у PCAP і вивід ss у контейнері застосунку "
    "разом вказали на помилковий рядок конфігурації; після відновлення порту запис recovered.pcap підтвердив успішне з'єднання і відповідь 200.")
r.p("Підпис виконавця: ____________      Підпис викладача: ____________")
print(r.build())

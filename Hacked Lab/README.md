# Incident Investigation Report: Hacked (CyberDefenders)

| Параметр | Значение |
| :--- | :--- |
| **Case ID / Lab** | Hacked (SOC Analyst Tier 2 — Level 6) |
| **Платформа** | CyberDefenders |
| **Категория / Сложность** | Endpoint Forensics (Linux DFIR) / Medium |
| **Объект исследования** | Образ диска `Webserver.E01` (LVM2: `VulnOSv2-vg-root`, `VulnOSv2-vg-swap_1`, `/dev/sda1`) |
| **Целевой хост и ОС** | `VulnOSv2` (Ubuntu Linux, kernel `3.13.0-24-generic`, timezone `Europe/Brussels`) |
| **Инструменты** | FTK Imager, Autopsy, Hashcat (`-m 1800`, `rockyou.txt`), Linux CLI (`grep`, `strings`) |
| **Уровень критичности** | **Critical** — полная компрометация хоста (`root`), создание бэкдор-учёток и попытка сокрытия следов |

---

## 1. Executive Summary

5 октября 2019 года веб-сервер `VulnOSv2` подвергся полной компрометации с внешнего узла **`192.168.210.131`**. Первоначальный доступ был получен через веб-приложение на базе устаревшей CMS **Drupal 7.26** (каталог `/var/www/html/jabc`) с запуском PHP-пейлоада **Meterpreter Reverse TCP**, подключившегося к управляющему серверу злоумышленника на порт **`4444/TCP`**.

После получения первичной оболочки атакующий повысил привилегии до `root` с помощью локального эксплойта ядра Linux **OverlayFS (`CVE-2015-1328`, файл `/tmp/37292.c`, автор `rebel`)**. Получив права суперпользователя, злоумышленник закрепился в системе двумя способами: создал скрытую системную учётную запись **`php`** (`UID/GID 999`) с добавлением в группу `sudo`, а также назначил интерактивную оболочку `/bin/bash` встроенной служебной учётной записи **`mail`** (`UID 8`). В ходе последующих интерактивных SSH-сессий под пользователем `mail` (с эскалацией через `sudo /bin/su -`) злоумышленник собрал чувствительные данные (`flag.txt`, `.psql_history`), модифицировал веб-скрипт (`scripts/update.php`), задал пароль для бэкдор-аккаунта `php` и предпринял попытку антифорензики — открыл в редакторе `/var/log/lastlog` и удалил исходный код эксплойта `/tmp/37292.c`.

---

## 2. Investigation Workflow

1. **Анализ структуры образа и преодоление ограничений LVM2:** при загрузке `Webserver.E01` в Autopsy раздел `vol6 (Linux LVM 0x8e)` не раскрылся нативно движком The Sleuth Kit, поэтому корневой логический том `VulnOSv2-vg-root` (`ext4`, 31 244 МБ) был исследован в FTK Imager и экспортирован в отдельный `Raw`-образ для индексации в Autopsy и текстового поиска в Linux CLI.
2. **Нормализация временных меток:** по файлу `/etc/timezone` определён часовой пояс системы — `Europe/Brussels`. На дату инцидента (5 октября 2019 года) действовало летнее время **CEST (`UTC+2`)**, что подтверждается точным двухчасовым сдвигом между записями `auth.log` (локальное время) и временными метками файловой системы / `lastlog` (UTC).
3. **Аудит аутентификации и учётных записей:** проанализированы `/var/log/auth.log`, `/var/log/lastlog`, `/etc/passwd`, `/etc/group`, `/etc/sudoers` и `/etc/shadow`.
4. **Офлайн-восстановление пароля:** извлечённый из `/etc/shadow` хеш `sha512crypt ($6$)` восстановлен по словарю `rockyou.txt` с помощью `Hashcat` (`-m 1800`).
5. **Реконструкция действий и веб-форензика:** изучены `/root/.bash_history`, артефакты `/tmp`, конфигурация `/etc/drupal/7`, метаданные темы `bartik.info` и PHP-скрипт обратного соединения.
6. **Восстановление удалённого эксплойта:** проверены директория `/tmp` и удалённые записи `ext4` для восстановления данных по `37292.c`.

---

## 3. Attack Timeline (UTC / CEST)

| Время (UTC) | Время (CEST, UTC+2) | Источник артефакта | Событие |
| :--- | :--- | :--- | :--- |
| `2019-10-05 10:34:36` | `12:34:36` | `bartik.info` (Accessed) | Обращение к файлам веб-приложения Drupal 7.26 |
| `2019-10-05 11:04:14` | `13:04:14` | `/tmp/apache-xTRhUVX` (Created/Modified) | Компиляция/появление ELF-бинарника в `/tmp` на этапе LPE |
| `2019-10-05 11:06:38` | `13:06:38` | `auth.log`, `/etc/passwd-`, `/etc/sudoers` | Выполнение `useradd -d /usr/php -m --system --shell /bin/bash --skel /etc/skel -G sudo php` из `/tmp` (`pts/0`) |
| `2019-10-05 11:14:04` | `13:14:04` | `auth.log`, `/root/.profile` | Успешное повышение прав `su[2721]` до `root` |
| `2019-10-05 11:14:38` | `13:14:38` | `/etc/passwd` (Modified), `.bash_history` | Редактирование `/etc/passwd` через `vim` (назначение `/bin/bash` учётке `mail`) |
| `2019-10-05 11:15:02` | `13:15:02` | `/root/flag.txt` (Accessed), `.bash_history` | Чтение `/root/flag.txt` |
| `2019-10-05 11:15:31` | `13:15:31` | `/root/.psql_history` (Accessed), `.bash_history` | Просмотр истории команд PostgreSQL (`cat .psql_history`), переход в `/var/www/html/jabc`, редактирование `scripts/update.php` |
| `2019-10-05 11:18:23` | `13:18:23` | `auth.log` | Закрытие сессии `su[2721]` и завершение SSH-соединения `sshd[2624]` (`192.168.210.131`) |
| `2019-10-05 11:18:54` | `13:18:54` | `auth.log` | Повторный SSH-вход под `mail` с `192.168.210.131:57704` (`sshd[2825]`), в `11:19:21` выполнен `sudo /bin/su -` |
| `2019-10-05 11:19:34` | `13:19:34` | `/root/.viminfo` (Modified), `.bash_history` | Попытка редактирования `/var/log/lastlog` через `vim` |
| `2019-10-05 11:20:57` | `13:20:57` | `auth.log` | Неудачная попытка SSH-входа под `mail` с `192.168.210.131:57706`, успешный вход в `11:21:03` (`sshd[2999]`) |
| `2019-10-05 11:21:24` | `13:21:24` | `auth.log` | Неудачная попытка `passwd php` от непривилегированной сессии (`passwd[3080]`), повторный `sudo /bin/su -` в `11:21:30` |
| `2019-10-05 11:21:39` | `13:21:39` | `auth.log` | Успешная смена пароля для бэкдор-учётки `php` (`passwd[3097]`) |
| `2019-10-05 11:23:34` | `13:23:34` | `auth.log`, `lastlog` | Финальный SSH-вход под `mail` с `192.168.210.131:57708` (`sshd[3108]`), в `11:23:39` выполнен `sudo /bin/su -` (`su[3164]`) |
| `2019-10-05 11:24:09` | `13:24:09` | `auth.log`, `/root/.bash_history` (Modified) | Удаление `/tmp/37292.c` (`rm 37292.c`), завершение root-сессии `su[3164]` и запись истории bash |
| `2019-10-05 11:24:11` | `13:24:11` | `auth.log` | Закрытие SSH-сессии пользователя `mail` (`192.168.210.131`) |

---

## 4. Technical Walkthrough

### 4.1 Идентификация системы и часовой пояс

По файлу `/etc/timezone` установлена системная временная зона **`Europe/Brussels`** (`CEST`, `UTC+2` в октябре), а по заголовкам логов `/var/log/auth.log` — имя скомпрометированного хоста **`VulnOSv2`**.

![System Timezone](screenshots/01_etc_timezone.png)

---

### 4.2 Вектор первичного доступа и C2 (Drupal 7.26 + PHP Meterpreter)

Анализ каталога `/etc/drupal` подтвердил наличие установленной CMS **Drupal** ветки `7`. Точная версия определена по метаданным упаковки в файле стандартной темы `bartik.info`: **`Drupal 7.26`** (`datestamp = "1389815930"`, сборка от `2014-01-15`). Данная версия критически устарела и уязвима к удалённой SQL-инъекции с последующим выполнением кода (**Drupalgeddon**, `CVE-2014-3704`).

![Drupal Config Directory](screenshots/14_etc_drupal_dir.png)

![Drupal Version in bartik.info](screenshots/15_drupal_bartik_info_version.png)

На веб-сервере (в директории сайта `/var/www/html/jabc`) обнаружен PHP-скрипт обратного соединения — классический staged-пейлоад **Metasploit PHP Meterpreter (`php/meterpreter/reverse_tcp`)**:
* **C2-адрес и порт:** `$ip = "192.168.210.131";` и `$port = 4444;`
* **Механизм работы:** скрипт последовательно пытается открыть TCP-сокет через `stream_socket_client`, `fsockopen` или `socket_create`/`socket_connect`, считывает 4-байтовый заголовок длины следующего этапа (`unpack("Nlen", $len)`), загружает основную нагрузку в память и выполняет её через `eval($b)` (с обходом Suhosin через `create_function`).

![PHP Meterpreter Reverse Shell](screenshots/16_php_meterpreter_reverse_shell.png)

---

### 4.3 Локальное повышение привилегий (OverlayFS LPE)

В истории команд суперпользователя `/root/.bash_history` зафиксировано удаление исходного кода эксплойта в каталоге `/tmp`: `rm 37292.c`. Файл `37292.c` (`ofs.c`) — публичный эксплойт локального повышения привилегий в ядре Linux **OverlayFS (`CVE-2015-1328`)**, автором которого является **`rebel`**. В каталоге `/tmp` также сохранились сопутствующие следы компиляции и запуска (`apache-xTRhUVX` — ELF-бинарник, созданный в `11:04:14 UTC`, и остаточные записи каталога `ofs-lib.so`).

---

### 4.4 Закрепление и компрометация учётных записей

Сразу после получения прав `root` злоумышленник создал скрытую бэкдор-учётную запись и обеспечил себе повторный доступ по SSH:

1. **Создание скрытого аккаунта `php` с правами `sudo`:** в `13:06:38 CEST` (`11:06:38 UTC`) из каталога `/tmp` была выполнена команда:
   ```bash
   /usr/sbin/useradd -d /usr/php -m --system --shell /bin/bash --skel /etc/skel -G sudo php
   ```
   Флаг `--system` позволил выдать учётной записи системный диапазон `UID/GID = 999` (чтобы скрыть её среди служебных аккаунтов в `/etc/passwd` и `/etc/group`), при этом учётке были назначены интерактивная оболочка `/bin/bash`, домашний каталог `/usr/php` и членство в группе `sudo` (согласно `/etc/sudoers`: `%sudo ALL=(ALL:ALL) ALL`).

![Useradd php in auth.log](screenshots/08_auth_log_useradd_php.png)

![Group entry for php](screenshots/09_etc_group_php.png)

![Sudoers configuration](screenshots/10_etc_sudoers.png)

![Passwd entry for php](screenshots/11_etc_passwd_php_entry.png)

2. **Модификация служебного аккаунта `mail`:** в `11:14:38 UTC` атакующий отредактировал `/etc/passwd` и сменил оболочку системного пользователя `mail` (`UID 8`) на `/bin/bash`, превратив его в интерактивную учётную запись для входа по SSH.

![Modified /etc/passwd](screenshots/06_etc_passwd_overview.png)

3. **Восстановление пароля из `/etc/shadow`:** с помощью **Hashcat** (`-m 1800`, `sha512crypt`) и словаря `rockyou.txt` за 1 секунду восстановлен слабый пароль — **`forensics`**.

![Hashcat password recovery](screenshots/07_hashcat_cracked_forensics.png)

---

### 4.5 Пост-эксплуатация, SSH-активность и антифорензика

По логам `/var/log/auth.log` и `/var/log/lastlog` подтверждено, что последним пользователем, входившим в систему, стал **`mail`** (`UID 8`) с адреса **`192.168.210.131`** (`2019-10-05 11:23:34 UTC` / `13:23:34 CEST`, `pts/1`, исходный порт `57708`). В каждой из SSH-сессий атакующий мгновенно повышал привилегии командой `sudo /bin/su -`.

![auth.log in FTK Imager](screenshots/02_auth_log_ftk.png)

![Last SSH login for mail](screenshots/03_auth_log_last_login_mail.png)

![Full SSH and sudo sequence in auth.log](screenshots/04_auth_log_full_sequence.png)

![Binary lastlog records](screenshots/05_var_log_lastlog.png)

![Successful su to root](screenshots/12_auth_log_su_root.png)

Анализ `/root/.bash_history` полностью раскрыл действия атакующего под `root`:
* **Разведка системы и поиск секретов:** `whoami`, `id`, `pwd`, `w`, чтение `/root/flag.txt` и истории PostgreSQL (`/root/.psql_history`).
* **Действия в веб-директории:** переход в `/var/www/html/jabc`, проверка `.htaccess`, редактирование `vim scripts/update.php`.
* **Настройка бэкдора:** установка пароля для учётной записи `php` (`passwd php` — со второй попытки, после повышения до `root` в `13:21:39 CEST`).
* **Попытка антифорензики:** попытка редактирования бинарного журнала входов (`vim /var/log/lastlog` в `11:19:34 UTC`, зафиксированная в `.viminfo`) и удаление исходного файла эксплойта (`cd /tmp/` -> `rm 37292.c` в финальной сессии перед выходом в `11:24:09 UTC`).

![Root bash_history](screenshots/13_root_bash_history.png)

---

## 5. Indicators of Compromise (IoCs)

| Тип IoC | Значение | Контекст |
| :--- | :--- | :--- |
| **IP-адрес C2 / атакующего** | `192.168.210.131` | Источник SSH-сессий под `mail` и адрес обратного подключения PHP Meterpreter |
| **Сетевой порт C2** | `4444/TCP` | Порт прослушивания для PHP Reverse Shell (`$port = 4444`) |
| **Вредоносный файл (удалён)** | `/tmp/37292.c` | Исходник LPE-эксплойта OverlayFS (`CVE-2015-1328`, автор `rebel`) |
| **Подозрительный бинарник** | `/tmp/apache-xTRhUVX` | ELF-файл (12 193 байт), созданный в `11:04:14 UTC` в ходе эксплуатации LPE |
| **Веб-скрипт / точка модификации** | `/var/www/html/jabc/scripts/update.php` | Файл веб-приложения, редактировавшийся атакующим под `root` |
| **Бэкдор-учётная запись** | `php` (`UID 999`, `GID 999`, `/usr/php`, `/bin/bash`) | Скрытая системная учётка, добавленная в группу `sudo` |
| **Скомпрометированная учётка** | `mail` (`UID 8`, `/var/mail`, `/bin/bash`) | Системная учётка, переведённая на интерактивный shell и использованная для SSH-доступа |
| **SHA-512 хеш / пароль** | `$6$zLaoLV8N$...I5prE.` → `forensics` | Слабый словарный пароль, восстановленный из `/etc/shadow` через `rockyou.txt` |

---

## 6. MITRE ATT&CK Mapping

| Тактика | ID техники | Название техники | Доказательства из расследования |
| :--- | :--- | :--- | :--- |
| **Initial Access** | `T1190` | Exploit Public-Facing Application | Устаревший **Drupal 7.26** (`/etc/drupal/7`, `bartik.info`), уязвимый к `CVE-2014-3704` |
| **Execution** | `T1059.004` | Command and Scripting Interpreter: Unix Shell | Выполнение команд через PHP Meterpreter и интерактивные сессии `/bin/bash` |
| **Persistence** | `T1136.001` | Create Account: Local Account | Создание скрытой системной учётки `php` (`useradd --system -G sudo php`) |
| **Persistence** | `T1098` | Account Manipulation | Изменение оболочки системной учётки `mail` на `/bin/bash` в `/etc/passwd` и смена пароля `php` |
| **Privilege Escalation** | `T1068` | Exploitation for Privilege Escalation | Локальный эксплойт ядра Linux OverlayFS `/tmp/37292.c` (`CVE-2015-1328`) |
| **Privilege Escalation** | `T1548.003` | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | Многократное выполнение `sudo /bin/su -` из-под скомпрометированной учётки `mail` |
| **Defense Evasion** | `T1070.002` | Indicator Removal: Clear Linux or Mac System Logs | Попытка редактирования `/var/log/lastlog` через `vim` |
| **Defense Evasion** | `T1070.004` | Indicator Removal: File Deletion | Удаление исходного кода эксплойта командой `rm 37292.c` в `/tmp` |
| **Discovery** | `T1033` | System Owner/User Discovery | Выполнение `whoami`, `id`, `w` в `/root/.bash_history` |
| **Credential Access** | `T1552.003` | Unsecured Credentials: Bash History | Просмотр `/root/.psql_history` для поиска учётных данных БД |
| **Command and Control** | `T1095` | Non-Application Layer Protocol | Прямое TCP-соединение PHP Meterpreter на `192.168.210.131:4444` |

---

## 7. Remediation & Hardening Recommendations

1. **Изоляция и переразвёртывание хоста:** поскольку был получен полный `root`-доступ и модифицировались системные и веб-файлы (`scripts/update.php`, `/etc/passwd`), сервер следует изолировать от сети, сохранить криминалистический образ и пересобрать ОС и веб-сервис с чистого эталонного образа.
2. **Обновление ОС и CMS:** обновить ядро Linux до поддерживаемой версии (устраняет `CVE-2015-1328` и смежные LPE) и мигрировать с неподдерживаемого **Drupal 7.26** на актуальную версию CMS с регулярным патч-менеджментом.
3. **Зачистка и аудит учётных записей:** удалить бэкдор-пользователя `php`, вернуть системной учётке `mail` оболочку `/usr/sbin/nologin`, отозвать лишние права в `/etc/sudoers` и `/etc/sudoers.d`, а также принудительно сменить все пароли на хосте и в PostgreSQL на сложные уникальные.
4. **Харденинг SSH и сети:** отключить `PasswordAuthentication` и `PermitRootLogin` в `/etc/ssh/sshd_config` (вход только по SSH-ключам для белого списка `AllowUsers`), ограничить исходящие соединения с веб-сервера на уровне межсетевого экрана (egress filtering заблокировал бы обратный коннект на `4444/TCP`) и смонтировать `/tmp` с опцией `noexec`.
5. **Мониторинг и детектирование (SOC/SIEM):** настроить централизованную отправку логов (`auth.log`, веб-логи, `auditd`) на внешний SIEM-сервер, чтобы локальное редактирование логов не скрывало следы атаки. Добавить правила `auditd` и SIEM-алерты на:
   * выполнение `useradd` / `usermod` (особенно с `-G sudo` или `--system` + `/bin/bash`);
   * модификацию `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, `/var/log/lastlog`;
   * запуск компиляторов (`gcc`) и исполняемых файлов из `/tmp`, `/var/tmp`, `/dev/shm` под пользователем веб-сервера (`www-data`).

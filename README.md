# Login Page Security Review — NV ProjectLab Cybersecurity Interview Task

## Layihə haqqında

Bu layihə DVWA (Damn Vulnerable Web Application) istifadə edərək sadə login sisteminin
təhlükəsizlik analizini aparmaq məqsədilə hazırlanmışdır. DVWA qəsdən zəif yazılmış,
leqal test üçün nəzərdə tutulmuş açıq mənbəli tətbiqdir.

Məqsəd hücum etmək deyil — zəiflikləri aşkar etmək, risk səviyyəsini düzgün
qiymətləndirmək və praktiki həll yolları təklif etməkdir.

## Test mühiti

- **Tətbiq:** DVWA (Damn Vulnerable Web Application)
- **Quraşdırma:** Docker konteyner (`vulnerables/web-dvwa` image-i) Kali Linux üzərində
  ```bash
  sudo docker run --rm -it -p 127.0.0.1:8080:80 vulnerables/web-dvwa
  ```
- **Ünvan:** http://127.0.0.1:8080 (yalnız localhost, şəbəkəyə açıq deyil)
- **Security Level:** Low (qəsdən zəif konfiqurasiya, zəiflikləri göstərmək üçün)
- **Alətlər:** Burp Suite Community Edition (proxy, Intruder), CrackStation (hash cracking)

Bütün testlər yalnız şəxsi lokal mühitdə (127.0.0.1) aparılmışdır, heç bir real/kənar
sistemə müraciət edilməmişdir.

### Quraşdırma və test konfiqurasiyası

![DVWA Docker qurulum əmri](screenshots/01-dvwa-docker-install.png)

![DVWA aşağı təhlükəsizlik səviyyəsi](screenshots/02-dvwa-low-security-level.png)

![Burp Suite proxy listener](screenshots/03-burp-proxy-listener.png)

![Firefox Burp proxy konfiqurasiyası](screenshots/04-firefox-proxy-settings.png)

## Tapılan zəifliklər

### 1. Brute Force Protection-un olmaması

**Risk səviyyəsi:** Critical

**Təsvir:** `/vulnerabilities/brute/` login formasına heç bir məhdudiyyət qoyulmayıb.
Burp Suite Intruder ilə `admin` istifadəçisi üçün 10 fərqli şifrə sınanmış və heç bir
rate-limit, lockout və ya CAPTCHA ilə qarşılaşılmamışdır. Düzgün şifrə (`password`)
cavab uzunluğunun fərqli olması (4741 bayt, digərləri 4702-4703 bayt) ilə dərhal
aşkar edilmişdir.

**Sübutlar:**

![DVWA brute-force login səhifəsi](screenshots/05-bruteforce-page.png)

![Burp Intruder payload konfiqurasiyası](screenshots/06-bruteforce-intruder-setup.png)

![Burp Intruder brute-force nəticələri](screenshots/07-bruteforce-intruder-results.png)

![Burp Suite intercept aktivdir](screenshots/08-burp-intercept-enabled.png)

![Burp-da ələ keçirilmiş brute-force sorğusu](screenshots/09-burp-bruteforce-request-details.png)

![Burp-da brute-force sorğusunun alternativ görünüşü](screenshots/10-burp-bruteforce-request-overview.png)

**Həll:**
- Hesab üzrə uğursuz cəhd sayının limitlənməsi (məs. 5 cəhddən sonra müvəqqəti lockout)
- IP üzrə rate-limiting
- Artan gecikmə (exponential backoff): 1s, 2s, 4s, 8s...
- Bir neçə uğursuz cəhddən sonra CAPTCHA
- Flask üçün nümunə kod (`flask-limiter` ilə):

```python
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(app, key_func=get_remote_address)

@app.route('/login', methods=['POST'])
@limiter.limit("5 per minute")
def login():
    ...
```

### 2. SQL Injection

**Risk səviyyəsi:** Critical

**Təsvir:** `/vulnerabilities/sqli/` səhifəsində `id` parametri birbaşa SQL sorğusuna
əlavə edilir, heç bir sanitizasiya və ya parametrləşdirmə aparılmır. Nəticədə
`1' OR '1'='1` ilə autentifikasiya məntiqi aldadılmış, `1' UNION SELECT user,
password FROM users#` ilə isə bütün istifadəçi cədvəli (login + hash-lənmiş
şifrələr) sızdırılmışdır.

**Sübutlar:**

![SQL Injection OR 1 equals 1 nəticəsi](screenshots/11-sqli-or-1-1.png)

![SQL Injection UNION ilə istifadəçi hash dump](screenshots/12-sqli-union-user-hash-dump.png)

**Həll:** Parametrləşdirilmiş sorğular (prepared statements) istifadə edilməlidir:

```python
# ZƏİF (vulnerable) versiya:
query = f"SELECT * FROM users WHERE user_id = '{user_id}'"

# DÜZGÜN (fixed) versiya:
cursor.execute("SELECT * FROM users WHERE user_id = %s", (user_id,))
```

### 3. Şifrələrin zəif saxlanması (Weak Password Storage)

**Risk səviyyəsi:** High

**Təsvir:** SQL Injection vasitəsilə əldə edilən şifrələr duzlanmamış (unsalted) MD5
hash formatındadır. MD5 artıq kriptoqrafik olaraq zəif hesab olunur və rainbow table
hücumlarına qarşı müdafiəsizdir. CrackStation.net kimi pulsuz onlayn alətlə hash
saniyələr ərzində açıq mətnə çevrilmişdir (`e99a18c428cb38d5f260853678922e03` →
`abc123`).

**Sübut:**

![CrackStation-da MD5 hash-in tapılmış nəticəsi](screenshots/13-crackstation-md5-cracked.png)

**Həll:** Şifrələr `bcrypt`, `argon2` və ya `scrypt` kimi, duzlanma (salting) və
"work factor" dəstəkləyən alqoritmlərlə hash-lənməlidir:

```python
import bcrypt

# Qeydiyyat zamanı:
hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())

# Login zamanı yoxlama:
bcrypt.checkpw(password.encode(), hashed)
```

## Brute-force qarşısının alınması üçün düşüncə

Hücumçu eyni hesaba dəqiqədə 1000 cəhd edərsə, bunun qarşısını çoxqatlı (layered)
müdafiə ilə almaq lazımdır:

1. **IP üzrə rate-limit** (məs. dəqiqədə 10 cəhd) — amma hücumçu IP-ni dəyişə bilər,
   ona görə də hesab üzrə limit də tələb olunur.
2. **Hesab üzrə progressiv gecikmə** (1s → 2s → 4s → 8s...) — bot üçün sürət kəskin
   azalır, normal istifadəçi isə demək olar ki, heç nə hiss etmir.
3. **Müvəqqəti lockout** (məs. 5 uğursuz cəhddən sonra 15 dəqiqəlik blok) — daimi
   blok yox, çünki bu, hücumçuya başqasının hesabını qəsdən bloklamaq imkanı verərdi
   (DoS).
4. **CAPTCHA yalnız bir neçə uğursuz cəhddən sonra göstərilməlidir** — adi
   istifadəçilər üçün UX pozulmasın.
5. **2FA (iki addımlı təsdiq)** — şifrə sızsa belə, hesab qorunur.
6. **Monitorinq və bildiriş** — şübhəli aktivlik aşkar olunduqda hesab sahibinə
   email/bildiriş göndərilməsi.
7. İstifadəçi təcrübəsini qorumaq üçün: hesabın mövcud olub-olmadığını
   açıqlamamaq ("istifadəçi tapılmadı" / "şifrə səhvdir" eyni mesajla
   göstərilməlidir), və bir dəfəlik səhv yazılış üçün istifadəçini
   cəzalandırmamaq.

## Əlavə: tam işlək nümunə tətbiq (Bonus)

Yuxarıda təsvir olunan zəifliklərin və həllərin necə işlədiyini göstərmək üçün
repozitoriyada iki kiçik Flask tətbiqi də mövcuddur:

- `vulnerable/app.py` — zəif versiya (SQL konkatenasiyası, açıq mətn/zəif şifrə
  müqayisəsi, brute-force məhdudiyyəti yoxdur)
- `fixed/app.py` — düzəldilmiş versiya: `werkzeug.security.check_password_hash`
  ilə təhlükəsiz şifrə yoxlanması, cəhd sayını məhdudlaşdıran lockout mexanizmi
  (`MAX_FAILURES`, `LOCK_SECONDS`), təhlükəsiz cookie parametrləri
  (`HTTPONLY`, `SAMESITE`)

Quraşdırma:
```bash
pip install -r requirements.txt
python fixed/app.py   # və ya vulnerable/app.py
```

Bu tətbiqlər əsas analiz DVWA üzərində aparıldığı üçün icbari deyil, yalnız
təklif olunan həllərin real kodda necə göründüyünü əlavə olaraq nümayiş etdirir.

## Nəticə

Üç kritik/yüksək səviyyəli zəiflik aşkar edilmişdir: Brute Force qorunmasının
olmaması, SQL Injection və zəif şifrə saxlanması. Bu zəifliklər bir-biri ilə
əlaqəlidir — SQL Injection vasitəsilə əldə edilən zəif hash-lər asanlıqla
sındırıla bilir. Təklif olunan həllər (parametrləşdirilmiş sorğular, bcrypt,
rate-limiting) sənaye standartı hesab olunan, real layihələrdə geniş istifadə
edilən yanaşmalardır.

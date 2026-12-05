# Login Page Security Review — NV ProjectLab Cybersecurity Interview Task

## Layihə haqqında

Bu hesabatda DVWA-nın login, Brute Force və SQL Injection səhifələrini yoxladım.
DVWA qəsdən zəif hazırlanmış təlim tətbiqidir; onu yalnız öz lokal labımda işlətdim.
Tapdıqlarımı aşağıda risk səviyyəsi və düzəliş nümunələri ilə qeyd etmişəm.

## Test mühiti

- **Tətbiq:** DVWA (Damn Vulnerable Web Application)
- **Quraşdırma:** Docker konteyner (`vulnerables/web-dvwa` image-i) Kali Linux üzərində
  ```bash
  sudo docker run --rm -it -p 127.0.0.1:8080:80 vulnerables/web-dvwa
  ```
- **Ünvan:** http://127.0.0.1:8080 (yalnız localhost, şəbəkəyə açıq deyil)
- **Security Level:** Low (qəsdən zəif konfiqurasiya, zəiflikləri göstərmək üçün)
- **Alətlər:** Burp Suite Community Edition (proxy, Intruder), CrackStation (hash cracking)

DVWA-ya göndərilən sorğular `127.0.0.1` ünvanında qaldı. CrackStation yoxlamasında
real hesab məlumatı deyil, yalnız DVWA-nın təlim bazasından götürülmüş MD5 hash istifadə etdim.

### Quraşdırma və test konfiqurasiyası

![DVWA Docker qurulum əmri](screenshots/01-dvwa-docker-install.png)

![DVWA aşağı təhlükəsizlik səviyyəsi](screenshots/02-dvwa-low-security-level.png)

![Burp Suite proxy listener](screenshots/03-burp-proxy-listener.png)

![Firefox Burp proxy konfiqurasiyası](screenshots/04-firefox-proxy-settings.png)

## Tapılan zəifliklər

### 1. Brute Force Protection-un olmaması

**Risk səviyyəsi:** Critical

**Nə gördüm:** `/vulnerabilities/brute/` səhifəsində `admin` üçün Burp Intruder ilə
10 şifrə yoxladım. Bu cəhdlər zamanı limit və ya müvəqqəti bloklama görünmədi.
`password` cəhdi 4741 baytlıq cavab qaytardı; qalan cavablar 4702–4703 bayt idi.
Fərq düzgün şifrəni müəyyən etməyə imkan verdi.

**Sübutlar:**

![DVWA brute-force login səhifəsi](screenshots/05-bruteforce-page.png)

![Burp Intruder payload konfiqurasiyası](screenshots/06-bruteforce-intruder-setup.png)

![Burp Intruder brute-force nəticələri](screenshots/07-bruteforce-intruder-results.png)

![Burp Suite intercept aktivdir](screenshots/08-burp-intercept-enabled.png)

![Burp-da ələ keçirilmiş brute-force sorğusu](screenshots/09-burp-bruteforce-request-details.png)

![Burp-da brute-force sorğusunun alternativ görünüşü](screenshots/10-burp-bruteforce-request-overview.png)

**Təklif etdiyim düzəliş:** cəhdləri həm hesab, həm də IP üzrə saymaq, ardıcıl səhvlərdən
sonra qısa artan gecikmə tətbiq etmək olar. CAPTCHA-nı hər kəsə göstərmək əvəzinə
şübhəli aktivlikdən sonra tələb etmək istifadəçiyə daha az mane olur. Flask nümunəsi:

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

**Nə gördüm:** `/vulnerabilities/sqli/` səhifəsinin `id` sahəsinə daxil edilən mətn
sorğuya birbaşa əlavə olunur. `1' OR '1'='1` bir neçə hesabın məlumatını qaytardı.
`1' UNION SELECT user, password FROM users#` sorğusunun nəticəsində istifadəçi
adları və onlara uyğun hash-lər göründü.

**Sübutlar:**

![SQL Injection OR 1 equals 1 nəticəsi](screenshots/11-sqli-or-1-1.png)

![SQL Injection UNION ilə istifadəçi hash dump](screenshots/12-sqli-union-user-hash-dump.png)

**Düzəliş:** sorğunu istifadəçi mətni ilə birləşdirməyin; dəyəri parametr kimi ötürün:

```python
# ZƏİF (vulnerable) versiya:
query = f"SELECT * FROM users WHERE user_id = '{user_id}'"

# DÜZGÜN (fixed) versiya:
cursor.execute("SELECT * FROM users WHERE user_id = %s", (user_id,))
```

### 3. Şifrələrin zəif saxlanması (Weak Password Storage)

**Risk səviyyəsi:** High

**Nə gördüm:** SQLi nəticəsində çıxan hash-lər duzlanmamış MD5 formatındadır.
CrackStation-da yoxladığım `e99a18c428cb38d5f260853678922e03` hash-i `abc123`
parolu ilə uyğun gəldi. MD5 şifrə saxlamaq üçün uyğun deyil: sürətlə hesablanır və
tez-tez istifadə olunan parolların hash-lərini tapmaq asandır.

**Sübut:**

![CrackStation-da MD5 hash-in tapılmış nəticəsi](screenshots/13-crackstation-md5-cracked.png)

**Düzəliş:** şifrələri Argon2id, bcrypt və ya scrypt ilə hash-ləyin. Bu alqoritmlər
hər şifrə üçün salt yaradır və yoxlamanı qəsdən daha baha edir:

```python
import bcrypt

# Qeydiyyat zamanı:
hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())

# Login zamanı yoxlama:
bcrypt.checkpw(password.encode(), hashed)
```

## Brute-force qarşısının alınması üçün düşüncə

Dəqiqədə 1000 cəhd təxminən saniyədə 17 sorğu deməkdir. Tək IP limiti yetərli olmaya bilər,
çünki sorğular müxtəlif ünvandan gələ bilər. Hesab üzrə sayğac və IP/subnet üzrə ayrıca
limit tətbiq edib, hədd aşanda gecikməni artırmaq daha uyğundur:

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

Lokal yoxlamada Brute Force məhdudiyyətinin olmadığını, SQL Injection vasitəsilə
istifadəçi məlumatlarının qaytarıldığını və MD5 hash-in asan tapıldığını gördüm.
Bu riskləri parametrli SQL sorğuları, uyğun şifrə hash alqoritmi və hesab/IP üzrə
cəhd limitləri azalda bilər.

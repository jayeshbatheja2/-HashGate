# 🔐 HashGate Name

**Hash-Based User Enumeration Scanner**

HashGate Name is a Python-based security testing tool designed to identify potential user enumeration vulnerabilities in web applications that use hashed user identifiers in URL paths.

### Features

- Automated hash-based user enumeration
- Built-in username wordlist
- Custom wordlist support
- Numeric ID range scanning
- Multiple hashing algorithms
- Multithreaded scanning
- Authentication cookie support
- Burp Suite proxy integration
- JSON result export
- Basic response analysis

### Supported Hash Algorithms

- MD5
- SHA1
- SHA256
- SHA512

### Requirements

```bash
pip install requests colorama tqdm
```

### Usage

**1. Basic scan**

```bash
python hashgate_name.py "http://authorized-target/profile/user/"
```

**2. Custom wordlist**

```bash
python hashgate_name.py "http://authorized-target/profile/user/" --wordlist names.txt --threads 30
```

**3. Numeric range scan**

```bash
python hashgate_name.py "http://authorized-target/profile/user/" --range 0 5000
```

**4. Authenticated scan**

```bash
python hashgate_name.py "http://authorized-target/profile/user/" --cookie "session=YOUR_SESSION"
```

**5. Burp Suite proxy integration**

```bash
python hashgate_name.py "http://authorized-target/profile/user/" --proxy http://127.0.0.1:8080
```

**6. Change hash algorithm**

```bash
python hashgate_name.py "http://authorized-target/profile/user/" --algo sha256
```

**7. Export results**

```bash
python hashgate_name.py "http://authorized-target/profile/user/" --out hits.json
```

### Output

The scanner reports:
- Candidate identifier
- Generated hash
- Matching URL
- HTTP response status
- Response length
- Response snippet

Results are saved in JSON format.

### Security Notice

Only scan applications you own or have explicit permission to test. Use conservative thread counts and respect rate limits. Authentication cookies must be kept private.

### Disclaimer

This project is intended for authorized penetration testing, CTF challenges, educational purposes, and security research.

**Author:** Jayesh Batheja

# Spring Boot Security Demo API

A Spring Boot REST API that **intentionally contains security vulnerabilities** for educational and security testing purposes.

> **Warning**: This application contains intentional security vulnerabilities. 

## Tech Stack

- Java 25 (ML-DSA and ML-KEM are built into the JDK from Java 24)
- Spring Boot 3.5.9
- Spring Data JPA
- H2 Database (in-memory)
- Swagger/OpenAPI (springdoc-openapi)
- Lombok
- Log4j 2.14.0 (vulnerable version)

## API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Redirects to Swagger UI |
| `/hello` | GET | Simple hello world endpoint |
| `/file?filename=` | GET | File read endpoint (vulnerable to path traversal) |
| `/ping?host=` | GET | Ping endpoint (vulnerable to command injection) |
| `/ping_secure?host=` | GET | Secure ping endpoint |
| `/swagger-ui/index.html` | GET | Swagger API documentation |
| `/crypto/legacy/...` | GET | Signatures and key exchange with non-post-quantum algorithms (reported by Snyk Code) |
| `/crypto/interim/...` | GET | The same with interim algorithms (not reported, still quantum-vulnerable) |
| `/crypto/pqc/...` | GET | The same with post-quantum algorithms (ML-DSA, ML-KEM) |

## Known Security Vulnerabilities

This project intentionally includes the following vulnerabilities for security testing:

### 1. Path Traversal (CWE-22)
The `/file` endpoint is vulnerable to path traversal attacks, allowing attackers to read arbitrary files from the system.

### 2. Command Injection (CWE-78)
The `/ping` endpoint is vulnerable to OS command injection, allowing attackers to execute arbitrary system commands.

### 3. Vulnerable Dependencies
- **Log4j 2.14.0** - Affected by Log4Shell (CVE-2021-44228)

### 4. Non-Post-Quantum Cryptography
Snyk Code reports public-key cryptography that the NSA's December 2026 post-quantum advisory lists as migration targets, as low severity `java/NonPqcEncryption` findings ([release note](https://updates.snyk.io/snyk-code-now-reports-cryptography-that-needs-a-post-quantum-migration-plan/)). Three controllers show the same operations at each stage of a migration:

| Step | Controller | Signatures | Key exchange | Snyk Code |
|------|------------|------------|--------------|-----------|
| 1. Legacy | `LegacyCryptoController` | RSA 2048, EC P-256, DSA, Ed25519 | DH 2048 | Reported (7 findings) |
| 2. Interim | `InterimCryptoController` | RSA 3072, EC P-384 | ECDH P-384 | Not reported, still quantum-vulnerable |
| 3. Post-quantum | `PostQuantumCryptoController` | ML-DSA-87 (FIPS 204) | ML-KEM-1024 (FIPS 203) | Not reported |

Step 2 clears the findings without completing the migration: Shor's algorithm breaks RSA and elliptic-curve cryptography at any key size. Step 3 uses the NIST post-quantum standards built into the JDK from Java 24, at the CNSA 2.0 parameter sets. The trade-off is size: an ML-DSA-87 signature is about 4.6 KB, compared with 256 bytes for RSA 2048.

Each endpoint returns only public values (key and signature sizes, whether the signature verifies, whether both parties derived the same secret).

## Prerequisites

- Java 25+
- Maven 3.6+

## How to Run

### Option 1: Maven (Local)

```bash
# Build the application
mvn install

# Run the application
java -jar target/demo-0.0.1-SNAPSHOT.jar
```

Or use the convenience script:

```bash
./build_and_run.sh
```


The API will be accessible at: http://localhost:8080

## Testing the Vulnerabilities

### Path Traversal Test

```bash
./path_traversal_vulnerability_test.sh
```

### Remote Exploit Tests

```bash
./remote_exploit_write_file.sh
./remote_exploit_stop_server.sh
```

## Security Scanning

This project is configured for security scanning with Snyk. Run scans to identify vulnerabilities:

```bash
# Scan for code vulnerabilities
snyk code test

# Scan for dependency vulnerabilities
snyk test
```

## Purpose

This application is designed for:
- Security training and education
- Demonstrating common web application vulnerabilities
- Testing security scanning tools (SAST/SCA)
- Learning secure coding practices by comparing vulnerable vs. secure implementations

## License

For educational use only.


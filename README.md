# certgo

用 Go 编写的证书解析命令行工具。可自动识别并解析 **PEM、DER、CRT、PKCS#12（.p12 / .pfx）** 等常见格式，输出证书、私钥、公钥、CSR 与 CRL 的详细信息，支持文本和 JSON 两种输出。

## 功能特性

- 自动识别格式，不依赖文件扩展名；也支持用 `-format` 强制指定
- 解析 X.509 证书：主题、签发者、序列号、有效期、签名算法、公钥类型/长度、SAN、Key Usage、Extended Key Usage、Basic Constraints、SKI/AKI、SHA-1/SHA-256 指纹、CRL/OCSP 地址等
- 解析 PEM 中的私钥（RSA / ECDSA / Ed25519 / X25519）与公钥，并自动匹配证书与私钥
- 解析 PKCS#12：提取证书链与私钥，支持带密码的 `.p12` / `.pfx`（含现代 AES 加密算法）
- 解析证书请求（CSR）和证书吊销列表（CRL）
- 自动判断证书是否过期、是否自签名
- 支持从标准输入读取（`-`），方便管道处理
- `-json` 输出结构化结果，便于脚本集成

## 构建

需要 Go 1.26+（本项目使用 Go 1.26 开发）：

```bash
go build -o gocert.exe .
```

跨平台构建可去掉 `.exe`：

```bash
go build -o gocert .
```

## 使用

```text
gocert [options] <file>
```

| 选项 | 说明 |
| --- | --- |
| `-json` | 以 JSON 格式输出 |
| `-password <pw>` | PKCS#12 文件或加密私钥的密码；也可通过环境变量 `GOCERT_PASSWORD` 提供 |
| `-format <fmt>` | 强制输入格式：`auto`（默认）、`pem`、`der`、`p12` |
| `-version` | 显示版本 |
| `-h`, `-help` | 显示帮助 |

文件参数为 `-` 时从标准输入读取。

### 示例

```bash
# PEM / CRT 证书
gocert server.crt

# DER 证书
gocert -format der server.der

# PKCS#12 / PFX，命令行传密码
gocert -password changeit server.pfx

# 通过环境变量传密码，避免出现在命令历史中
export GOCERT_PASSWORD=changeit      # PowerShell: $env:GOCERT_PASSWORD="changeit"
gocert server.p12

# JSON 输出
gocert -json server.pem

# 管道 / 标准输入
cat server.pem | gocert -
```

### 文本输出示例

```text
File:           server.pem
Format:         PEM
Certificates:   2
Private keys:   1

Certificate [1] (end-entity, private key [1])
  Subject:                   CN=www.example.com,O=Example Inc,C=CN
  Issuer:                    CN=Example Root CA,O=Example,C=CN
  Serial Number:             0x7D2
  Version:                   3
  Not Before:                2026-12-09 10:26:48 UTC
  Not After:                 2027-03-11 10:26:48 UTC
  Validity:                  valid (89 days left)
  Signature Algorithm:       ECDSA-SHA256
  Public Key:                ECDSA P-256 256 bits
  Subject Alt Names:         DNS:www.example.com, DNS:example.com, IP:127.0.0.1
  Key Usage:                 Digital Signature, Key Encipherment
  Extended Key Usage:        TLS Web Server Authentication
  Basic Constraints:         CA:FALSE
  Subject Key ID:            55:66:77:88
  Authority Key ID:          11:22:33:44
  SHA-1 Fingerprint:         96:2D:54:1C:39:DA:3F:B3:5F:29:C8:B3:6B:F7:C2:3C:E9:B3:0C:36
  SHA-256 Fingerprint:       12:14:A9:12:0A:F6:0E:61:03:4C:22:65:24:D1:E8:53:80:C6:1D:25:CA:E7:96:AA:46:8D:5D:D9:DD:B6:4B:02
  Self-Signed:               no

Certificate [2] (CA)
  ...

Private Key [1]
  Type:                      ECDSA P-256 256 bits
  Source:                    PRIVATE KEY
  Matches Certificate:       [1]
```

### JSON 输出

每个证书对象包含 `subject`、`issuer`、`serialNumber`、`notBefore` / `notAfter`、`expired`、`signatureAlgorithm`、`publicKeyAlgorithm`、`subjectAltNames`、`keyUsage`、`extendedKeyUsage`、`basicConstraints`、`sha1Fingerprint`、`sha256Fingerprint`、`selfSigned`、`pem` 等字段；私钥不会输出 PEM，避免泄露密钥。

```bash
gocert -json server.pfx | jq '.certificates[] | {subject, notAfter, sha256Fingerprint}'
```

## 格式识别规则

1. 内容中出现 PEM armor（`-----BEGIN ...-----`）时按 PEM 解析；
2. 否则依次尝试 DER 证书 / 私钥 / 公钥 / CSR / CRL；
3. 再尝试 PKCS#12；
4. 全部失败时返回带诊断信息的错误。

因此 `.crt`、`.cer` 等扩展名无论是 PEM 还是 DER 编码都能解析。

## 说明与限制

- 工具只做**解析**，不校验证书链的信任关系；仅判断证书是否自签名、是否在有效期内。
- PKCS#12 中由 Windows / OpenSSL / Java 等工具生成的文件均可解析；密码错误时会明确提示。
- 传统加密 PEM 私钥（`Proc-Type: 4,ENCRYPTED`）可用 `-password` 解密。
- PKCS#8 加密私钥（`-----BEGIN ENCRYPTED PRIVATE KEY-----`）受 Go 标准库限制，暂不自动解密，会标记为加密状态。
- OpenSSH 私钥格式仅识别，不做解析。
- PKCS#7 / P7B 证书包暂不支持。

## 测试

```bash
go test ./...
```

测试覆盖 PEM、DER、PKCS#12（含错误密码与信任库）、CSR、文本/JSON 输出和标准输入等场景。

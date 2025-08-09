# 🔐 Secure Local Chat Application

A multi-client end-to-end encrypted chat application demonstrating secure communication protocols with cryptographic transparency.

![Python](https://img.shields.io/badge/Python-3.7+-blue.svg)
![Crypto](https://img.shields.io/badge/Encryption-AES--256--CBC-red.svg)
![Key Exchange](https://img.shields.io/badge/Key%20Exchange-RSA--2048-orange.svg)

## 🚀 Quick Start

### Windows (Recommended)

```bash
# Navigate to project directory
cd "path\to\Secure-Chat-Project"

# Run the application
start_chat.bat
```

### Cross-Platform

```bash
# Activate virtual environment
venv\Scripts\activate        # Windows
source venv/bin/activate     # Linux/Mac

# Install dependencies
pip install -r requirements.txt

# Launch application
python start_chat.py
```

## 📦 Installation

### Prerequisites

- **Python 3.7+**
- **GUI Display** (for chat windows)

### Setup Steps

1. **Extract/Clone** the project files
2. **Run** `start_chat.bat` (Windows) or follow cross-platform steps above

The application automatically:

- Creates virtual environment
- Installs dependencies (`cryptography`, `pycryptodome`)
- Launches server and two client windows

## 📖 Usage

1. **Launch**: Run `start_chat.py` - opens 3 windows:

   - 🖥️ **Server Window**: Shows encrypted message data
   - 💬 **Client-1 Window**: First user's chat interface
   - 💬 **Client-2 Window**: Second user's chat interface

2. **Chat**: Type in either client window and press Enter

   - **Your messages**: Appear in blue
   - **Received messages**: Appear in green

3. **Monitor**: Watch real-time encryption in server window

## 🔐 How It Works

### Architecture

```
Client-1 ──[AES Encrypted]──▶ Server ──[AES Re-encrypted]──▶ Client-2
```

### Cryptographic Flow

1. **Key Exchange** (RSA-2048)

   - Each client generates unique AES-256 key
   - Encrypts their AES key with server's RSA public key
   - Sends encrypted AES key to server

2. **Message Encryption** (AES-256-CBC + HMAC-SHA256)

   - Client-1 encrypts message with their AES key
   - Sends encrypted message to server
   - Server decrypts with Client-1's key
   - Server re-encrypts with Client-2's key
   - Client-2 receives and decrypts with their key

3. **Security Properties**
   - **Confidentiality**: Messages encrypted end-to-end
   - **Integrity**: HMAC prevents tampering
   - **Authentication**: RSA keys verify client identity
   - **Forward Secrecy**: New session keys each run

### What You'll See

**Client Windows (Clean Chat):**

```
[14:30:15] 📨 Alice: Hello!          (blue - sent)
[14:30:18] 📨 Bob: Hi there!         (green - received)
```

**Server Window (Encryption Details):**

```
📨 Encrypted message received from Alice:
   Raw data: {'iv': 'abc123...', 'data': 'def456...', 'hmac': 'ghi789...'}
🔐 Alice -> AES-256 decryption -> Processing...
✅ Message relayed to Bob (AES-256 encrypted)
   Encrypted for Bob: {'iv': 'xyz789...', 'data': 'uvw456...', 'hmac': 'rst123...'}
```

## ⚙️ Configuration

Edit `config.json` to customize:

```json
{
  "clients": {
    "client1": { "name": "Alice" },
    "client2": { "name": "Bob" }
  }
}
```

## 🔧 Troubleshooting

**Application won't start:**

```bash
python --version  # Check Python 3.7+
pip install -r requirements.txt --force-reinstall
```

**GUI windows don't appear:**

- Windows: Check firewall settings
- Linux: Set `DISPLAY` variable
- Mac: Grant terminal permissions

## 📁 Project Files

**Essential Components:**

- `start_chat.py` - Main launcher
- `server.py` + `server_gui.py` - Server components
- `client.py` + `client_gui.py` - Client components
- `crypto_utils.py` - Encryption/decryption functions
- `config.json` - Client configuration
- `requirements.txt` - Dependencies

---

_Built for cybersecurity education and cryptographic transparency._

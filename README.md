# graduation-thesis-robotic-arm-pc

PC-side (host) software for a graduation thesis project: a **secure USB command
channel** to a robotic arm controlled by an NXP FRDM-MCXN947 board.

The PC opens an authenticated, encrypted channel to the board over USB HID and
sends robot commands over it. Every command is protected with an **ECDH P-256**
key agreement followed by **AES-256-CBC + AES-256-CMAC** (encrypt-then-MAC), so
no plaintext command ever crosses the wire.

> Firmware counterpart: [`graduation-thesis-robotic-arm-mcu`](https://github.com/iclalbogar/graduation-thesis-robotic-arm-mcu)

---

## Demo — Color Sorter

The channel is exercised by a vision-based color-sorting demo. A webcam detects
the color of an object; the host encrypts the corresponding command and sends it
to the arm, which drops the object **LEFT** or **RIGHT** accordingly.

| Blue → sort LEFT | Green → drop RIGHT |
|---|---|
| ![Color sorter deciding LEFT](docs/images/mavi.jpeg) | ![Color sorter dropping RIGHT](docs/images/yeşil.png) |

---

## How it works

```
  PC (this repo)                                  FRDM-MCXN947 (firmware)
  ┌───────────────────────────┐                  ┌───────────────────────────┐
  │ application (color sorter) │                  │        robot arm           │
  ├───────────────────────────┤                  ├───────────────────────────┤
  │ SecureSession              │  ECDH handshake  │ secure_channel.c           │
  │  ├ crypto  (P-256/AES/CMAC)│ <==============> │  (ELS hardware crypto)     │
  │  └ protocol(64B HID frames)│  AES-256 records │ hid_generic.c              │
  ├───────────────────────────┤                  ├───────────────────────────┤
  │ MCXN947_USB_Comm (pyusb)   │ ==== USB HID ==> │ USB device stack           │
  └───────────────────────────┘   64-byte reports └───────────────────────────┘
```

### Handshake (ECDH P-256)

1. PC → `HELLO`
2. MCU → `MCU_PUBKEY` (raw 64-byte X‖Y point)
3. PC → `PC_PUBKEY`
4. Both sides compute the ECDH shared secret `Z` and expand it with a
   **NIST SP800-56C one-step KDF (SHA-256)** into two independent keys —
   `K_CBC` and `K_CMAC`. The KDF exactly reproduces the MCU's ELS
   `mcuxClEls_Hkdf_Sp80056c` so both sides derive byte-identical keys.
5. MCU → `HANDSHAKE_DONE` → channel is `READY`.

### Record format (per message)

Encrypt-then-MAC: `IV ‖ ciphertext ‖ CMAC-tag`

- Fresh random 16-byte IV per message
- AES-256-CBC with PKCS#7 padding
- AES-256-CMAC over `MSG_ENC_DATA ‖ IV ‖ ciphertext`; the tag is **verified
  before** decryption. Any MAC/padding failure tears the session down.

### Wire framing

Logical messages are split into **64-byte HID frames** with a 3-byte header
(`type`, `frame_idx`, `frame_cnt`) + 61 payload bytes. See
[`source/security/protocol.py`](source/security/protocol.py) — this format is
mirrored bit-for-bit by `secure_channel.h` on the MCU.

---

## Project layout

```
graduation-thesis-robotic-arm-pc/
├── source/
│   ├── application/
│   │   ├── app.py                 # entry point: camera -> tracker -> arm commands
│   │   ├── object_tracker.py      # webcam vision / scene tracking
│   │   ├── arm_controller.py      # decision state machine -> SecureSession
│   │   └── arm_commands.py        # command encoding for the arm
│   ├── communication/
│   │   ├── communication_usb.py   # pyusb/libusb transport (MCXN947_USB_Comm)
│   │   └── libusb-1.0.dll          # bundled Windows libusb backend
│   └── security/
│       ├── crypto.py              # ECDH P-256, SP800-56C KDF, AES-CBC + CMAC
│       ├── protocol.py            # 64-byte HID frame encode/decode/reassembly
│       └── session.py             # SecureSession state machine (handshake/send/recv)
├── test/
│   ├── test_arm_commands.py
│   ├── test_arm_controller.py
│   ├── test_crypto.py
│   ├── test_protocol.py
│   └── test_session_mock.py
├── conftest.py                    # puts source/ on sys.path for tests
├── requirements.txt
└── README.md
```

---

## Requirements

- Windows (a Windows `libusb-1.0.dll` is bundled in `source/communication/`)
- Python 3.10+ (`str | None` unions / `list[bytes]` annotations are used)
- An FRDM-MCXN947 running the companion firmware, enumerating as USB
  `VID 0x1FC9 / PID 0x00A2`

Install dependencies:

```bash
pip install -r requirements.txt
```

`requirements.txt`:

```
pyusb>=1.2
cryptography>=42
pytest>=8
opencv-python>=4.8
numpy>=1.24
```

> On Windows, the board's HID interface may need a WinUSB/libusb driver
> (e.g. via [Zadig](https://zadig.akeo.ie/)) for `pyusb` to claim it.

---

## Running

Run the full color-sorter application (board attached):

```bash
python source/application/app.py
```

Vision-only, no board — logs the commands it would send:

```bash
python source/application/app.py --dry-run
```

### Secure-channel smoke test

A minimal handshake + echo is built into the transport module:

```bash
python source/communication/communication_usb.py
```

Expected output (abridged):

```
Device found. Configuring...
Starting ECDH P-256 handshake...
Secure channel established (AES-256-CBC + AES-CMAC).
Sending encrypted: b'hello from PC'
Board replied (decrypted): b'...'
```

### Using the API directly

```python
from communication.communication_usb import MCXN947_USB_Comm
from security.session import SecureSession

comm = MCXN947_USB_Comm(vid=0x1FC9, pid=0x00A2, timeout=2000)
comm.connect()

session = SecureSession(comm)
session.handshake()                 # ECDH + key derivation
session.send(b"SORT:LEFT")          # AES-256 encrypted + CMAC
reply = session.recv()              # decrypted + verified
session.close()
comm.disconnect()
```

---

## Tests

The crypto and protocol layers have no hardware dependency and are unit-tested;
`test_session_mock.py` drives a full handshake against an in-memory fake
transport.

```bash
pytest
```

---

## License

MIT — see [LICENSE](LICENSE).

# POLARIS-X v1.2

POLARIS-X is a desktop application for encrypting and decrypting text. It uses a Tkinter graphical interface and the `PX1` token format.

## Features

- Encrypt and decrypt text from a desktop interface.
- Store encrypted output in the `PX1.<Base64URL>` format.
- Derive encryption keys from passwords with Argon2id.
- Protect messages with authenticated XChaCha20-Poly1305 encryption.
- Generate random passwords and display a heuristic password-strength estimate.
- Read PX1 tokens compatible with versions 1.0, 1.1, and 1.2.

## Requirements

- Python 3.10 or later.
- Tkinter. It is included with many Python distributions; some Linux distributions package it separately.
- PyNaCl.
- argon2-cffi.

## Installation

Install the required Python packages:

```bash
python -m pip install --upgrade pynacl argon2-cffi
```

## Run from source

Run the application with:

```bash
python polaris_x_v1.2_pep8.py
```

If `icon.png` is placed in the same directory as the Python file, the application will try to use it as the window icon. Pillow is optional; without it, Tkinter will try to load the PNG directly.

## Build a Windows executable

Install PyInstaller and the application dependencies:

```cmd
py -m pip install --upgrade pyinstaller pynacl argon2-cffi pillow
```

To build a single-file executable with an application icon, place both `icon.png` and `icon.ico` next to the Python file and run this command in Command Prompt:

```cmd
py -m PyInstaller --noconfirm --clean --onefile --windowed --icon "icon.ico" --name "POLARIS-X" --add-data "icon.png:." --collect-all nacl --collect-all argon2 "polaris_x_v1.2_pep8.py"
```

If you do not have the icon files, use this command instead:

```cmd
py -m PyInstaller --noconfirm --clean --onefile --windowed --name "POLARIS-X" --collect-all nacl --collect-all argon2 "polaris_x_v1.2_pep8.py"
```

The executable will be created at:

```text
dist/POLARIS-X.exe
```

## Security notes

POLARIS-X is an independent project and has not undergone an independent cryptographic security audit. Do not rely on it as the sole protection for highly sensitive data without having the implementation and your use case reviewed. Keep your passwords private, and do not publish passwords, secret keys, or real encrypted data alongside the source code.

The password-strength indicator is a heuristic intended as a usability aid. It is not a guarantee that a password is secure.

## PX1 format compatibility

The PX1 container format is used by POLARIS-X versions 1.0, 1.1, and 1.2. Changing the format constants may break compatibility with existing tokens.

## License

POLARIS-X is licensed under the **MIT License**.

You are free to use, copy, modify, merge, publish, distribute, sublicense, and sell copies of this software, subject to the terms of the MIT License.

See the [LICENSE](LICENSE) file for the full license text.
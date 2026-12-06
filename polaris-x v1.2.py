

"""
POLARIS-X v1.2 - утилита шифрования и расшифрования текста
===========================================================

Python 3.10+
GUI: Tkinter
Крипто: Argon2id + XChaCha20-Poly1305
Библиотеки: pynacl, argon2-cffi   (необязательно: pillow - для чёткой иконки)
Формат: PX1.<Base64URL>   (не изменился: токены v1.0, v1.1 и v1.2 совместимы)

Иконка окна: положите файл icon.png в ту же папку, где лежит этот файл.

Установка:
    python -m pip install --upgrade pynacl argon2-cffi

Запуск:
    python polaris_x.py
"""

from __future__ import annotations

import base64
import os
import queue
import re
import secrets
import string
import sys
import threading
import tkinter as tk
import tkinter.font as tkfont
import unicodedata
from tkinter import messagebox, ttk
from types import SimpleNamespace


try:
    import nacl.bindings
    from argon2.low_level import hash_secret_raw, Type as Argon2Type
except ImportError:
    _r = tk.Tk()
    _r.withdraw()

    messagebox.showerror(
        "Отсутствуют зависимости",
        "Для работы POLARIS-X нужны библиотеки:\n\n"
        "    - PyNaCl\n"
        "    - argon2-cffi\n\n"
        "Установите их командой:\n\n"
        "    python -m pip install --upgrade pynacl argon2-cffi",
    )

    _r.destroy()
    sys.exit(1)


APP_NAME = "POLARIS-X"
APP_VERSION = "1.2"
APP_YEAR = "2026"
APP_AUTHOR = "@Idanie"
APP_CITY = "RUSSIA"
APP_ID = "Idanie.PolarisX.1.2"
ICON_FILE = "icon.png"


MAGIC = b"PX01"
VERSION = 0x01
PREFIX = "PX1."

SALT_LEN = 16
NONCE_LEN = 24
KEY_LEN = 32
TAG_LEN = 16

HEADER_LEN = 4 + 1 + 4 + 1 + 1

DEFAULT_MEMORY_KIB = 65536
DEFAULT_ITERATIONS = 3
DEFAULT_PARALLELISM = 4


MIN_MEMORY_KIB = 8192
MAX_MEMORY_KIB = 262144

MIN_ITERATIONS = 1
MAX_ITERATIONS = 10

MIN_PARALLELISM = 1
MAX_PARALLELISM = 16


def validate_argon2_params(
    memory_kib: int,
    iterations: int,
    parallelism: int,
) -> None:
    """Проверяет параметры Argon2 перед запуском KDF."""

    if not (MIN_MEMORY_KIB <= memory_kib <= MAX_MEMORY_KIB):
        raise ValueError(
            f"Недопустимый параметр Argon2 memory: {memory_kib} KiB"
        )

    if not (MIN_ITERATIONS <= iterations <= MAX_ITERATIONS):
        raise ValueError(
            f"Недопустимый параметр Argon2 iterations: {iterations}"
        )

    if not (MIN_PARALLELISM <= parallelism <= MAX_PARALLELISM):
        raise ValueError(
            f"Недопустимый параметр Argon2 parallelism: {parallelism}"
        )


def derive_key(
    password: str,
    salt: bytes,
    memory_kib: int,
    iterations: int,
    parallelism: int,
) -> bytes:
    """Argon2id -> 256-битный ключ."""

    validate_argon2_params(memory_kib, iterations, parallelism)

    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=iterations,
        memory_cost=memory_kib,
        parallelism=parallelism,
        hash_len=KEY_LEN,
        type=Argon2Type.ID,
    )


def encrypt_text(plaintext: str, password: str) -> str:
    """
    Зашифровать строку.

    Формат:  PX1.<Base64URL>

    Внутри:  HEADER | SALT | NONCE | CIPHERTEXT + TAG
    """

    if not password:
        raise ValueError("Пароль не может быть пустым")


    message = unicodedata.normalize("NFC", plaintext).encode("utf-8")

    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)


    header = (
        MAGIC
        + bytes([VERSION])
        + DEFAULT_MEMORY_KIB.to_bytes(4, "big")
        + bytes([DEFAULT_ITERATIONS, DEFAULT_PARALLELISM])
    )

    key = derive_key(
        password,
        salt,
        DEFAULT_MEMORY_KIB,
        DEFAULT_ITERATIONS,
        DEFAULT_PARALLELISM,
    )

    try:
        ciphertext = (
            nacl.bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
                message,
                header,
                nonce,
                key,
            )
        )
    except AttributeError as exc:
        raise RuntimeError(
            "Установленная версия PyNaCl "
            "не поддерживает XChaCha20-Poly1305.\n\n"
            "Обновите библиотеку:\n"
            "python -m pip install --upgrade pynacl"
        ) from exc

    packet = header + salt + nonce + ciphertext


    b64 = base64.urlsafe_b64encode(packet).rstrip(b"=").decode("ascii")

    return PREFIX + b64


def decrypt_text(token: str, password: str) -> str:
    """Расшифровать токен PX1.<Base64URL>."""

    if not password:
        raise ValueError("Пароль не может быть пустым")


    s = "".join(token.split())

    if not s.startswith(PREFIX):
        raise ValueError(
            "Неверный формат: строка должна начинаться с «PX1.»"
        )

    body = s[len(PREFIX):]

    if not body:
        raise ValueError("После префикса PX1. отсутствуют данные")

    if not re.fullmatch(r"[A-Za-z0-9_-]+", body):
        raise ValueError("Некорректные символы в Base64URL")

    padding = "=" * (-len(body) % 4)

    try:
        packet = base64.urlsafe_b64decode(body + padding)
    except Exception as exc:
        raise ValueError("Ошибка декодирования Base64URL") from exc

    minimum_length = HEADER_LEN + SALT_LEN + NONCE_LEN + TAG_LEN

    if len(packet) < minimum_length:
        raise ValueError("Пакет слишком короткий или повреждён")


    header = packet[:HEADER_LEN]

    if header[:4] != MAGIC:
        raise ValueError("Неизвестный формат: MAGIC не совпадает")

    if header[4] != VERSION:
        raise ValueError(f"Неподдерживаемая версия формата: {header[4]}")

    memory_kib = int.from_bytes(header[5:9], "big")
    iterations = header[9]
    parallelism = header[10]


    validate_argon2_params(memory_kib, iterations, parallelism)


    offset = HEADER_LEN
    salt = packet[offset:offset + SALT_LEN]

    offset += SALT_LEN
    nonce = packet[offset:offset + NONCE_LEN]

    offset += NONCE_LEN
    ciphertext = packet[offset:]

    if len(ciphertext) < TAG_LEN:
        raise ValueError(
            "Повреждённый пакет: отсутствует криптографический тег"
        )


    key = derive_key(password, salt, memory_kib, iterations, parallelism)


    try:
        message = (
            nacl.bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
                ciphertext,
                header,
                nonce,
                key,
            )
        )

    except AttributeError as exc:
        raise RuntimeError(
            "Установленная версия PyNaCl "
            "не поддерживает XChaCha20-Poly1305.\n\n"
            "Обновите библиотеку:\n"
            "python -m pip install --upgrade pynacl"
        ) from exc

    except Exception as exc:
        raise ValueError(
            "Не удалось расшифровать: "
            "неверный пароль или повреждённые данные"
        ) from exc

    try:
        return message.decode("utf-8")

    except UnicodeDecodeError as exc:
        raise ValueError(
            "Расшифрованные данные не являются корректным UTF-8"
        ) from exc


PASSWORD_SYMBOLS = "!@#$%^&*-_=+"

COMMON_PASSWORDS = frozenset(
    {
        "123456",
        "123456789",
        "1234567890",
        "password",
        "password1",
        "qwerty",
        "qwerty123",
        "admin",
        "admin123",
        "letmein",
        "welcome",
        "iloveyou",
        "000000",
        "111111",
    }
)

WEAK_SEQUENCES = (
    "0123456789",
    "9876543210",
    "abcdefghijklmnopqrstuvwxyz",
    "zyxwvutsrqponmlkjihgfedcba",
    "qwertyuiop",
    "poiuytrewq",
    "asdfghjkl",
    "lkjhgfdsa",
    "zxcvbnm",
    "mnbvcxz",
)


def _has_repeated_pattern(password: str) -> bool:
    """Проверяет, состоит ли пароль из повторения одного фрагмента."""

    for pattern_length in range(1, len(password) // 2 + 1):
        if len(password) % pattern_length:
            continue

        pattern = password[:pattern_length]
        if pattern * (len(password) // pattern_length) == password:
            return True

    return False


def _contains_weak_sequence(password: str) -> bool:
    """Находит простые последовательности цифр, букв и клавиатуры."""

    normalized = password.casefold()

    for sequence in WEAK_SEQUENCES:
        for index in range(len(sequence) - 3):
            if sequence[index:index + 4] in normalized:
                return True

    return False


def generate_password(length: int = 20) -> str:
    """Случайный пароль: гарантированно есть строчная, заглавная,
    цифра и символ.
    """

    pools = [
        string.ascii_lowercase,
        string.ascii_uppercase,
        string.digits,
        PASSWORD_SYMBOLS,
    ]

    alphabet = "".join(pools)
    chars = [secrets.choice(p) for p in pools]
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]

    secrets.SystemRandom().shuffle(chars)

    return "".join(chars)


def password_score(pwd: str) -> int:
    """Оценивает пароль от 0 до 4 с учётом предсказуемых шаблонов."""

    if not pwd:
        return 0

    normalized = pwd.casefold()
    if normalized in COMMON_PASSWORDS:
        return 0

    length = len(pwd)
    unique_count = len(set(normalized))

    if unique_count == 1:
        return 0

    classes = sum(
        (
            any(char.islower() for char in pwd),
            any(char.isupper() for char in pwd),
            any(char.isdigit() for char in pwd),
            any(not char.isalnum() for char in pwd),
        )
    )

    score = (
        int(length >= 8)
        + int(length >= 12)
        + int(length >= 16)
        + int(classes >= 3)
    )

    if _has_repeated_pattern(normalized):
        score = min(score, 1)

    if unique_count <= 2:
        score = min(score, 1)
    elif unique_count <= 3:
        score = min(score, 2)

    if _contains_weak_sequence(normalized):
        score -= 2

    if re.search(r"(.)\1{3,}", normalized):
        score -= 1

    return max(0, min(score, 4))


def rate_password(pwd: str) -> tuple[str, str]:
    """Оценка пароля -> (слово, kind)."""

    if not pwd:
        return "", ""

    score = password_score(pwd)

    if score <= 1:
        return "слабый", "err"

    if score == 2:
        return "средний", "warn"

    return "хороший", "ok"


C = {

    "bg": "#0c1519",
    "panel": "#121f25",
    "panel_hi": "#1a2b33",
    "border": "#25404a",
    "input_bg": "#0a1217",
    "mono_bg": "#081015",


    "fg": "#e7f0f2",
    "fg_dim": "#86a1aa",


    "accent": "#5ad1c0",
    "accent_hi": "#82e4d6",
    "accent_lo": "#2f8f86",
    "on_accent": "#06201d",


    "success": "#9be28b",
    "warn": "#f0c674",
    "error": "#ff8a9a",
}

KIND_COLOR = {
    "ok": C["success"],
    "warn": C["warn"],
    "err": C["error"],
}


AURORA = ("#5ad1c0", "#7aa7ff", "#b18cff")


UI_FONT_CANDIDATES = (
    "Segoe UI Variable Text", "Segoe UI", "SF Pro Text", "Helvetica Neue",
    "Ubuntu", "Noto Sans", "DejaVu Sans",
)

MONO_FONT_CANDIDATES = (
    "Cascadia Mono", "Consolas", "Menlo", "SF Mono",
    "DejaVu Sans Mono", "Liberation Mono", "Courier New",
)

FONT_UI = ("Segoe UI", 10)
FONT_UI_B = ("Segoe UI", 10, "bold")
FONT_TEXT = ("Segoe UI", 11)
FONT_SMALL = ("Segoe UI", 9)
FONT_H1 = ("Segoe UI", 22, "bold")
FONT_H2 = ("Segoe UI", 13, "bold")
FONT_MONO = ("Consolas", 10)
FONT_MONO_S = ("Consolas", 9)


SCALE = 1.0


def init_fonts(root: tk.Tk) -> None:
    """Выбирает шрифты, которые реально есть в системе."""

    global FONT_UI, FONT_UI_B, FONT_TEXT, FONT_SMALL, FONT_H1, FONT_H2
    global FONT_MONO, FONT_MONO_S

    families = set(tkfont.families(root))

    ui = next(
        (f for f in UI_FONT_CANDIDATES if f in families),
        tkfont.nametofont("TkDefaultFont").actual("family"),
    )

    mono = next(
        (f for f in MONO_FONT_CANDIDATES if f in families),
        tkfont.nametofont("TkFixedFont").actual("family"),
    )

    FONT_UI = (ui, 10)
    FONT_UI_B = (ui, 10, "bold")
    FONT_TEXT = (ui, 11)
    FONT_SMALL = (ui, 9)
    FONT_H1 = (ui, 22, "bold")
    FONT_H2 = (ui, 13, "bold")
    FONT_MONO = (mono, 10)
    FONT_MONO_S = (mono, 9)


def prepare_windows() -> None:
    """Windows: чёткий интерфейс на масштабе > 100% и своя иконка
    в панели задач.
    """

    if sys.platform != "win32":
        return

    try:
        import ctypes

        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            ctypes.windll.user32.SetProcessDPIAware()


        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_ID)

    except Exception:
        pass


def resource_path(name: str) -> str:
    """Путь к файлу рядом с программой (работает и из PyInstaller)."""

    base = getattr(sys, "_MEIPASS", None) or os.path.dirname(
        os.path.abspath(__file__)
    )

    return os.path.join(base, name)


def apply_window_icon(root: tk.Tk) -> bool:
    """Ставит icon.png как иконку окна. Возвращает True, если получилось."""

    path = resource_path(ICON_FILE)

    if not os.path.isfile(path):
        return False

    images = []

    try:

        from PIL import Image, ImageTk

        resample = getattr(Image, "Resampling", Image).LANCZOS

        src = Image.open(path).convert("RGBA")
        side = max(src.size)

        square = Image.new("RGBA", (side, side), (0, 0, 0, 0))
        square.paste(
            src,
            ((side - src.width) // 2, (side - src.height) // 2),
        )

        for size in (16, 24, 32, 48, 64, 128, 256):
            images.append(
                ImageTk.PhotoImage(square.resize((size, size), resample))
            )

    except Exception:
        images = []

    if not images:

        try:
            img = tk.PhotoImage(file=path)


            factor = -(-max(img.width(), img.height()) // 256)

            if factor > 1:
                img = img.subsample(factor, factor)

            images = [img]

        except tk.TclError:
            return False

    try:
        root.iconphoto(True, *images)
    except tk.TclError:
        return False


    root._polaris_icons = images

    return True


def style_windows_titlebar(root: tk.Tk) -> None:
    """Windows 10/11: тёмный заголовок окна в цвет темы."""

    if sys.platform != "win32":
        return

    def colorref(hex_color: str) -> int:
        r, g, b = (int(hex_color[i:i + 2], 16) for i in (1, 3, 5))
        return r | (g << 8) | (b << 16)

    try:
        import ctypes

        root.update_idletasks()

        hwnd = ctypes.windll.user32.GetParent(root.winfo_id())
        dwm = ctypes.windll.dwmapi

        def set_attr(attr: int, value: int) -> None:
            v = ctypes.c_int(value)
            dwm.DwmSetWindowAttribute(
                hwnd, attr, ctypes.byref(v), ctypes.sizeof(v)
            )

        set_attr(20, 1)
        set_attr(19, 1)
        set_attr(35, colorref(C["bg"]))
        set_attr(36, colorref(C["fg"]))

    except Exception:
        pass


def _round_rect(canvas, x1, y1, x2, y2, r, **kw):
    """Скруглённый прямоугольник через сглаженный многоугольник."""

    pts = [
        x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r,
        x2, y2 - r, x2, y2, x2 - r, y2, x1 + r, y2,
        x1, y2, x1, y2 - r, x1, y1 + r, x1, y1,
    ]

    return canvas.create_polygon(pts, smooth=True, **kw)


class RoundButton(tk.Canvas):
    """Кнопка со скруглёнными углами: наведение, нажатие, фокус
    с клавиатуры.
    """

    PALETTE = {

        "ghost": (C["panel_hi"], C["fg"], C["panel_hi"], C["border"], C["fg"]),
        "primary": (C["accent"], C["on_accent"], C["accent"],
                    C["accent_hi"], C["on_accent"]),
        "success": (
            "#1f3a2c",
            C["success"],
            "#1f3a2c",
            "#285039",
            C["success"],
        ),
        "tab": (C["bg"], C["fg_dim"], C["bg"], C["panel_hi"], C["fg"]),
        "tab_on": (C["accent"], C["on_accent"], C["accent"],
                   C["accent"], C["on_accent"]),
    }

    def __init__(
        self,
        parent,
        text,
        command,
        *,
        kind="ghost",
        width=None,
        height=36,
        radius=10,
        font=None,
        pad=18,
        reserve=(),
    ):
        font = font or FONT_UI_B


        measure = tkfont.Font(font=font).measure
        natural = (
            max(measure(s) for s in (text, *reserve))
            + 2 * int(pad * SCALE)
        )

        super().__init__(
            parent,
            width=int(width * SCALE) if width else natural,
            height=int(height * SCALE),
            bg=parent.cget("bg"),
            highlightthickness=0,
            bd=0,
            cursor="hand2",
            takefocus=1,
        )

        self._font = font
        self._command = command
        self._kind = kind
        self._radius = int(radius * SCALE)
        self._text = text
        self._shown = text
        self._enabled = True
        self._hover = False
        self._pressed = False
        self._focused = False
        self._flash_job = None

        self.bind("<Configure>", lambda e: self._draw())
        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)
        self.bind("<ButtonPress-1>", self._on_press)
        self.bind("<ButtonRelease-1>", self._on_release)
        self.bind("<FocusIn>", lambda e: self._set_focus(True))
        self.bind("<FocusOut>", lambda e: self._set_focus(False))
        self.bind("<space>", self._on_key)
        self.bind("<Return>", self._on_key)

    def set_text(self, text: str) -> None:
        self._text = text
        self._shown = text
        self._draw()

    def set_enabled(self, enabled: bool) -> None:
        self._enabled = enabled
        self._pressed = False
        self.configure(cursor="hand2" if enabled else "arrow")
        self._draw()

    def set_kind(self, kind: str) -> None:
        self._kind = kind
        self._draw()

    def flash_text(self, text: str, ms: int = 1400) -> None:
        """Временно показывает другую подпись (подтверждение действия)."""

        if self._flash_job is not None:
            self.after_cancel(self._flash_job)

        self._shown = text
        self._draw()
        self._flash_job = self.after(ms, self._unflash)

    def _unflash(self) -> None:
        self._flash_job = None
        self._shown = self._text
        self._draw()

    def _on_enter(self, _):
        self._hover = True
        self._draw()

    def _on_leave(self, _):
        self._hover = False
        self._pressed = False
        self._draw()

    def _on_press(self, _):
        if self._enabled:
            self._pressed = True
            self._draw()

    def _on_release(self, event):
        was_pressed = self._pressed
        self._pressed = False
        self._draw()

        inside = (
            0 <= event.x <= self.winfo_width()
            and 0 <= event.y <= self.winfo_height()
        )

        if was_pressed and inside and self._enabled:
            self._command()

    def _on_key(self, _):
        if self._enabled:
            self._command()

        return "break"

    def _set_focus(self, focused: bool) -> None:
        self._focused = focused
        self._draw()

    def _draw(self) -> None:

        self.delete("all")

        w = self.winfo_width()
        h = self.winfo_height()

        if w <= 1 or h <= 1:
            w = self.winfo_reqwidth()
            h = self.winfo_reqheight()

        fill, fg, outline, hover_fill, hover_fg = self.PALETTE[self._kind]

        if not self._enabled:
            fill, fg, outline = C["panel"], C["fg_dim"], C["border"]

        elif self._pressed or self._hover:
            fill, fg = hover_fill, hover_fg

        ring = C["accent_hi"] if (self._focused and self._enabled) else outline

        _round_rect(
            self,
            1, 1, w - 1, h - 1,
            self._radius,
            fill=fill,
            outline=ring,
            width=2 if self._focused else 1,
        )

        self.create_text(
            w / 2,
            h / 2,
            text=self._shown,
            fill=fg,
            font=self._font,
        )


class AuroraLine(tk.Canvas):
    """Тонкая линия-сияние под шапкой: единственный «яркий» элемент окна."""

    STEPS = 120

    def __init__(self, parent, height=3):
        super().__init__(
            parent,
            height=max(2, int(height * SCALE)),
            bg=C["bg"],
            highlightthickness=0,
            bd=0,
        )

        self.bind("<Configure>", lambda e: self._draw())

    @staticmethod
    def _mix(a: str, b: str, t: float) -> str:

        ca = [int(a[i:i + 2], 16) for i in (1, 3, 5)]
        cb = [int(b[i:i + 2], 16) for i in (1, 3, 5)]

        return "#" + "".join(
            f"{round(x + (y - x) * t):02x}" for x, y in zip(ca, cb)
        )

    def _color_at(self, t: float) -> str:

        stops = AURORA

        if t <= 0.5:
            return self._mix(stops[0], stops[1], t / 0.5)

        return self._mix(stops[1], stops[2], (t - 0.5) / 0.5)

    def _draw(self) -> None:

        self.delete("all")

        w = self.winfo_width()
        h = self.winfo_height()

        if w <= 1:
            return

        n = self.STEPS
        step = w / n

        for i in range(n):
            self.create_rectangle(
                i * step,
                0,
                (i + 1) * step + 1,
                h,
                width=0,
                fill=self._color_at(i / (n - 1)),
            )


def styled_text(parent, *, height=10, mono=True):
    """Текстовое поле с тёмным оформлением и тонким скроллбаром."""

    wrapper = tk.Frame(parent, bg=C["panel"])

    text = tk.Text(
        wrapper,
        height=height,
        wrap="word",
        bg=C["mono_bg"] if mono else C["input_bg"],
        fg=C["fg"],
        insertbackground=C["accent"],
        selectbackground=C["accent_lo"],
        selectforeground="#ffffff",
        relief="flat",
        bd=0,
        highlightthickness=2,
        highlightbackground=C["border"],
        highlightcolor=C["accent"],
        font=FONT_MONO if mono else FONT_TEXT,
        padx=12,
        pady=10,
        spacing1=1,
        spacing3=1,
        undo=True,
    )

    scroll = ttk.Scrollbar(
        wrapper,
        orient="vertical",
        command=text.yview,
        style="Polaris.Vertical.TScrollbar",
    )

    text.configure(yscrollcommand=scroll.set)

    scroll.pack(side="right", fill="y", padx=(6, 0))
    text.pack(side="left", fill="both", expand=True)

    return text, wrapper


def add_placeholder(text_widget: tk.Text, message: str) -> tk.Label:
    """Подсказка внутри пустого поля (исчезает, когда появляется текст)."""

    label = tk.Label(
        text_widget,
        text=message,
        bg=text_widget.cget("bg"),
        fg=C["fg_dim"],
        font=FONT_TEXT,
        anchor="w",
        cursor="xterm",
    )

    label.place(x=14, y=11)
    label.bind("<Button-1>", lambda e: text_widget.focus_set())

    return label


def set_text(widget: tk.Text, value: str) -> None:
    """Заменяет содержимое Text, даже если он в режиме «только чтение»."""

    state = str(widget.cget("state"))

    widget.configure(state="normal")
    widget.delete("1.0", "end")
    widget.insert("1.0", value)
    widget.configure(state=state)


def get_text(widget: tk.Text) -> str:
    return widget.get("1.0", "end-1c")


PAD = 28
IN = 20


class PolarisXApp:

    def __init__(self, root: tk.Tk):

        global SCALE

        self.root = root

        self.root.title(f"{APP_NAME} v{APP_VERSION} - шифрование текста")


        try:
            SCALE = min(3.0, max(1.0, root.winfo_fpixels("1i") / 96.0))
        except tk.TclError:
            SCALE = 1.0

        self.scale = SCALE
        self.win_w = int(1080 * SCALE)
        self.win_h = int(790 * SCALE)

        self.root.geometry(f"{self.win_w}x{self.win_h}")
        self.root.minsize(int(900 * SCALE), int(690 * SCALE))
        self.root.configure(bg=C["bg"])


        self.pages = {}
        self.panes = {}
        self.tabs = {}
        self.current = "encrypt"
        self._busy = False
        self._status_timer = None

        self._install_styles()
        self._install_key_bindings()
        self._build_header()
        self._build_statusbar()
        self._build_pages()

        self.switch("encrypt")

    def center_window(self):
        """Ставит окно по центру экрана (и не больше самого экрана)."""

        self.root.update_idletasks()

        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()

        w = min(self.win_w, sw - 60)
        h = min(self.win_h, sh - 100)

        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 2 - 20)

        self.root.geometry(f"{w}x{h}+{x}+{y}")

    def _install_styles(self):

        st = ttk.Style()

        try:
            st.theme_use("clam")
        except tk.TclError:
            pass


        try:
            st.layout(
                "Polaris.Vertical.TScrollbar",
                [(
                    "Vertical.Scrollbar.trough",
                    {
                        "sticky": "ns",
                        "children": [(
                            "Vertical.Scrollbar.thumb",
                            {"expand": "1", "sticky": "nswe"},
                        )],
                    },
                )],
            )
        except tk.TclError:
            pass

        st.configure(
            "Polaris.Vertical.TScrollbar",
            background=C["border"],
            troughcolor=C["panel"],
            bordercolor=C["panel"],
            arrowcolor=C["fg_dim"],
            darkcolor=C["border"],
            lightcolor=C["border"],
            relief="flat",
            width=int(10 * SCALE),
        )

        st.map(
            "Polaris.Vertical.TScrollbar",
            background=[("active", C["accent_lo"]), ("pressed", C["accent"])],
            darkcolor=[("active", C["accent_lo"]), ("pressed", C["accent"])],
            lightcolor=[("active", C["accent_lo"]), ("pressed", C["accent"])],
        )

        st.configure(
            "Polaris.Horizontal.TProgressbar",
            background=C["accent"],
            troughcolor=C["input_bg"],
            bordercolor=C["panel"],
            darkcolor=C["accent"],
            lightcolor=C["accent"],
            thickness=4,
        )

    def _install_key_bindings(self):

        r = self.root


        for seq in ("<Control-Return>", "<Control-KP_Enter>"):
            r.bind(seq, lambda e: self._run_current())


        r.bind("<Control-Key-1>", lambda e: self.switch("encrypt"))
        r.bind("<Control-Key-2>", lambda e: self.switch("decrypt"))
        r.bind("<Control-Key-3>", lambda e: self.switch("about"))

        def select_all(event):
            w = event.widget

            if isinstance(w, tk.Text):
                w.tag_add("sel", "1.0", "end-1c")
                return "break"

            if isinstance(w, tk.Entry):
                w.select_range(0, "end")
                w.icursor("end")
                return "break"

            return None

        def virtual(name):
            def handler(event):
                try:
                    event.widget.event_generate(name)
                except tk.TclError:
                    pass

                return "break"

            return handler

        for cls in ("Text", "Entry"):

            r.bind_class(cls, "<Control-a>", select_all)

            for keysym, handler in (
                ("Cyrillic_es", virtual("<<Copy>>")),
                ("Cyrillic_em", virtual("<<Paste>>")),
                ("Cyrillic_che", virtual("<<Cut>>")),
                ("Cyrillic_ef", select_all),
                ("Cyrillic_ES", virtual("<<Copy>>")),
                ("Cyrillic_EM", virtual("<<Paste>>")),
                ("Cyrillic_CHE", virtual("<<Cut>>")),
                ("Cyrillic_EF", select_all),
            ):
                try:
                    r.bind_class(cls, f"<Control-{keysym}>", handler)
                except tk.TclError:
                    pass

    def _run_current(self):

        if self.current in ("encrypt", "decrypt"):
            self.do_action(self.current)

    def _build_header(self):

        head = tk.Frame(self.root, bg=C["bg"])
        head.pack(fill="x", padx=PAD, pady=(20, 0))
        head.columnconfigure(0, weight=1)

        left = tk.Frame(head, bg=C["bg"])
        left.grid(row=0, column=0, sticky="w")

        tk.Label(
            left,
            text=APP_NAME,
            bg=C["bg"],
            fg=C["fg"],
            font=FONT_H1,
        ).pack(anchor="w")

        tk.Label(
            left,
            text="Шифрование текста: Argon2id и XChaCha20-Poly1305",
            bg=C["bg"],
            fg=C["fg_dim"],
            font=FONT_UI,
        ).pack(anchor="w", pady=(2, 0))

        tabbar = tk.Frame(head, bg=C["bg"])
        tabbar.grid(row=0, column=1, sticky="se", pady=(0, 2))

        for key, label in (
            ("encrypt", "Шифрование"),
            ("decrypt", "Расшифрование"),
            ("about", "О программе"),
        ):

            b = RoundButton(
                tabbar,
                label,
                lambda k=key: self.switch(k),
                kind="tab",
                height=38,
                radius=12,
                pad=20,
            )

            b.pack(side="left", padx=(6, 0))

            self.tabs[key] = b

        AuroraLine(self.root).pack(fill="x", padx=PAD, pady=(16, 0))

    def switch(self, key: str):

        if key not in self.pages:
            return

        self.current = key

        for page in self.pages.values():
            page.pack_forget()

        self.pages[key].pack(fill="both", expand=True)

        for k, b in self.tabs.items():
            b.set_kind("tab_on" if k == key else "tab")


        pane = self.panes.get(key)

        if pane is not None:
            (
                pane.pwd_entry
                if not pane.pwd_var.get()
                else pane.inp
            ).focus_set()

    def _build_pages(self):

        self.container = tk.Frame(self.root, bg=C["bg"])
        self.container.pack(fill="both", expand=True, padx=PAD, pady=(18, 8))

        self.pages = {
            "encrypt": self._build_crypt_page("encrypt"),
            "decrypt": self._build_crypt_page("decrypt"),
            "about": self._build_about_page(),
        }

    @staticmethod
    def _panel(parent):

        return tk.Frame(
            parent,
            bg=C["panel"],
            highlightthickness=1,
            highlightbackground=C["border"],
        )

    @staticmethod
    def _caption(parent, title):

        return tk.Label(
            parent,
            text=title,
            bg=C["panel"],
            fg=C["fg_dim"],
            font=FONT_UI_B,
        )

    def _field_header(self, parent, title, pady=(16, 6)):
        """Подпись поля и счётчик символов справа.

        Возвращает label счётчика.
        """

        row = tk.Frame(parent, bg=C["panel"])
        row.pack(fill="x", padx=IN, pady=pady)

        self._caption(row, title).pack(side="left")

        counter = tk.Label(
            row,
            text="0 симв.",
            bg=C["panel"],
            fg=C["fg_dim"],
            font=FONT_SMALL,
        )

        counter.pack(side="right")

        return counter

    @staticmethod
    def _bind_field(
        text_widget: tk.Text,
        counter: tk.Label,
        placeholder: tk.Label,
    ):
        """Счётчик и подсказка обновляются при любом изменении текста."""

        def on_modified(_):

            if not text_widget.edit_modified():
                return

            value = get_text(text_widget)

            counter.configure(text=f"{len(value)} симв.")

            if value:
                placeholder.place_forget()
            else:
                placeholder.place(x=14, y=11)

            text_widget.edit_modified(False)

        text_widget.bind("<<Modified>>", on_modified)

    def _build_crypt_page(self, mode: str) -> tk.Frame:

        encrypt = mode == "encrypt"

        page = tk.Frame(self.container, bg=C["bg"])

        page.columnconfigure(0, weight=1, uniform="c")
        page.columnconfigure(1, weight=1, uniform="c")
        page.rowconfigure(0, weight=1)

        left = self._panel(page)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 9))

        right = self._panel(page)
        right.grid(row=0, column=1, sticky="nsew", padx=(9, 0))

        pane = SimpleNamespace(mode=mode)
        self.panes[mode] = pane


        self._caption(left, "Пароль").pack(anchor="w", padx=IN, pady=(IN, 6))

        pwd_row = tk.Frame(left, bg=C["panel"])
        pwd_row.pack(fill="x", padx=IN)

        pane.pwd_var = tk.StringVar()

        pane.pwd_entry = tk.Entry(
            pwd_row,
            textvariable=pane.pwd_var,
            show="*",
            bg=C["input_bg"],
            fg=C["fg"],
            insertbackground=C["accent"],
            selectbackground=C["accent_lo"],
            selectforeground="#ffffff",
            relief="flat",
            bd=0,
            highlightthickness=2,
            highlightbackground=C["border"],
            highlightcolor=C["accent"],
            font=FONT_MONO,
        )

        pane.pwd_entry.pack(side="left", fill="x", expand=True, ipady=8)
        pane.pwd_entry.bind("<Return>", lambda e: self.do_action(mode))

        pane.eye_btn = RoundButton(
            pwd_row,
            "Показать",
            lambda: self._set_pwd_visible(
                pane, pane.pwd_entry.cget("show") != ""
            ),
            height=38,
            reserve=("Скрыть",),
        )

        pane.eye_btn.pack(side="left", padx=(8, 0))

        if encrypt:

            tools = tk.Frame(left, bg=C["panel"])
            tools.pack(fill="x", padx=IN, pady=(10, 0))

            RoundButton(
                tools,
                "Сгенерировать",
                lambda: self._gen_password(pane),
                height=32,
                pad=14,
            ).pack(side="left", padx=(0, 8))

            pane.copy_pwd_btn = RoundButton(
                tools,
                "Копировать пароль",
                lambda: self._copy_password(pane),
                height=32,
                pad=14,
                reserve=("Пароль скопирован",),
            )

            pane.copy_pwd_btn.pack(side="left")

            meter_row = tk.Frame(left, bg=C["panel"])
            meter_row.pack(fill="x", padx=IN, pady=(12, 0))

            pane.meter = tk.Canvas(
                meter_row,
                width=int(116 * SCALE),
                height=max(4, int(6 * SCALE)),
                bg=C["panel"],
                highlightthickness=0,
                bd=0,
            )

            pane.meter.pack(side="left")

            pane.strength = tk.Label(
                meter_row,
                text="",
                bg=C["panel"],
                fg=C["fg_dim"],
                font=FONT_SMALL,
                anchor="w",
            )

            pane.strength.pack(side="left", padx=(12, 0))

            self._draw_meter(pane.meter, 0, C["border"])

            pane.pwd_var.trace_add(
                "write",
                lambda *_: self._update_strength(pane),
            )

        else:
            pane.meter = None
            pane.strength = None

        pane.in_count = self._field_header(
            left,
            "Открытый текст" if encrypt else "Зашифрованный текст (PX1.…)",
            pady=(18, 6),
        )

        pane.inp, in_wrap = styled_text(left, height=12, mono=not encrypt)
        in_wrap.pack(fill="both", expand=True, padx=IN, pady=(0, 12))

        in_hint = add_placeholder(
            pane.inp,
            "Введите текст, который нужно зашифровать"
            if encrypt
            else "Вставьте сообщение, которое начинается с PX1.",
        )

        self._bind_field(pane.inp, pane.in_count, in_hint)

        in_btn_row = tk.Frame(left, bg=C["panel"])
        in_btn_row.pack(fill="x", padx=IN, pady=(0, 12))

        RoundButton(
            in_btn_row,
            "Вставить",
            lambda: self._paste_into(pane),
            height=34,
        ).pack(side="left", padx=(0, 8))

        RoundButton(
            in_btn_row,
            "Очистить",
            lambda: self._clear(pane.inp, "Поле ввода очищено"),
            height=34,
        ).pack(side="left")

        action_row = tk.Frame(left, bg=C["panel"])
        action_row.pack(fill="x", padx=IN, pady=(0, 6))

        pane.action_label = "Зашифровать" if encrypt else "Расшифровать"

        pane.action_btn = RoundButton(
            action_row,
            pane.action_label,
            lambda: self.do_action(mode),
            kind="primary",
            height=46,
            radius=12,
        )

        pane.action_btn.pack(fill="x")


        prog_holder = tk.Frame(left, bg=C["panel"], height=6)
        prog_holder.pack(fill="x", padx=IN, pady=(0, IN - 4))
        prog_holder.pack_propagate(False)

        pane.progress = ttk.Progressbar(
            prog_holder,
            mode="indeterminate",
            style="Polaris.Horizontal.TProgressbar",
        )


        pane.out_count = self._field_header(
            right,
            "Зашифрованный текст" if encrypt else "Расшифрованный текст",
            pady=(IN, 6),
        )

        pane.out, out_wrap = styled_text(right, height=12, mono=encrypt)
        out_wrap.pack(fill="both", expand=True, padx=IN, pady=(0, 12))

        out_hint = add_placeholder(
            pane.out,
            "Здесь появится зашифрованное сообщение"
            if encrypt
            else "Здесь появится расшифрованный текст",
        )

        self._bind_field(pane.out, pane.out_count, out_hint)


        pane.out.configure(state="disabled")
        pane.out.bind("<Button-1>", lambda e: pane.out.focus_set())

        out_btn_row = tk.Frame(right, bg=C["panel"])
        out_btn_row.pack(fill="x", padx=IN, pady=(0, 12))

        pane.copy_btn = RoundButton(
            out_btn_row,
            "Копировать",
            lambda: self._copy_out(pane),
            kind="success",
            height=34,
            reserve=("Скопировано",),
        )

        pane.copy_btn.pack(side="left", padx=(0, 8))

        RoundButton(
            out_btn_row,
            "Очистить",
            lambda: self._clear(pane.out, "Поле результата очищено"),
            height=34,
        ).pack(side="left", padx=(0, 8))

        RoundButton(
            out_btn_row,
            "Передать в расшифрование" if encrypt else "Передать в шифрование",
            lambda: self._transfer(mode),
            height=34,
        ).pack(side="left")

        hint = tk.Label(
            right,
            text=(
                "Сохраните пароль: без него сообщение не расшифровать."
                if encrypt
                else
                "Сообщение должно начинаться с «PX1.»: префикс обязателен."
            ),
            bg=C["panel"],
            fg=C["fg_dim"],
            font=FONT_SMALL,
            wraplength=420,
            justify="left",
        )

        hint.pack(anchor="w", padx=IN, pady=(0, IN))


        right.bind(
            "<Configure>",
            lambda e: hint.configure(
                wraplength=max(200, e.width - 2 * IN - 4)
            ),
        )

        return page

    @staticmethod
    def _set_pwd_visible(pane, visible: bool):

        pane.pwd_entry.configure(show="" if visible else "*")
        pane.eye_btn.set_text("Скрыть" if visible else "Показать")

    def _gen_password(self, pane):

        pane.pwd_var.set(generate_password(20))
        self._set_pwd_visible(pane, True)

        self.set_status(
            "Сгенерирован пароль из 20 символов. "
            "Сохраните его: без пароля сообщение не расшифровать",
            "ok",
        )

    def _copy_password(self, pane):

        pwd = pane.pwd_var.get()

        if not pwd:
            self.set_status("Пароль пуст: нечего копировать", "err")
            return

        self._to_clipboard(pwd)
        pane.copy_pwd_btn.flash_text("Пароль скопирован")
        self.set_status("Пароль скопирован в буфер обмена", "ok")

    @staticmethod
    def _draw_meter(canvas, filled: int, color: str):
        """Четыре сегмента: сколько закрашено, показывает надёжность пароля."""

        canvas.delete("all")

        w = canvas.winfo_reqwidth()
        h = canvas.winfo_reqheight()

        gap = max(3, int(4 * SCALE))
        seg = (w - 3 * gap) // 4

        for i in range(4):
            x = i * (seg + gap)

            canvas.create_rectangle(
                x, 0, x + seg, h,
                width=0,
                fill=color if i < filled else C["border"],
            )

    def _update_strength(self, pane):

        pwd = pane.pwd_var.get()

        if not pwd:
            pane.strength.configure(text="")
            self._draw_meter(pane.meter, 0, C["border"])
            return

        word, kind = rate_password(pwd)
        color = KIND_COLOR.get(kind, C["fg_dim"])

        pane.strength.configure(
            text=f"Надёжность: {word}  (длина {len(pwd)})",
            fg=color,
        )

        self._draw_meter(pane.meter, max(1, password_score(pwd)), color)

    def _to_clipboard(self, data: str):

        self.root.clipboard_clear()
        self.root.clipboard_append(data)
        self.root.update()

    def _paste_into(self, pane):

        try:
            data = self.root.clipboard_get()
        except tk.TclError:
            self.set_status("Буфер обмена пуст", "err")
            return

        set_text(pane.inp, data)
        self.set_status("Вставлено из буфера обмена", "ok")

    def _clear(self, widget: tk.Text, message: str):

        set_text(widget, "")
        self.set_status(message)

    def _copy_out(self, pane):

        data = get_text(pane.out)

        if not data.strip():
            self.set_status("Нечего копировать", "err")
            return

        self._to_clipboard(data)
        pane.copy_btn.flash_text("Скопировано")
        self.set_status("Результат скопирован в буфер обмена", "ok")

    def _transfer(self, mode: str):
        """Переносит результат (и пароль, если в целевом поле он пуст)."""

        pane = self.panes[mode]
        data = get_text(pane.out)

        if not data.strip():
            self.set_status("Нечего переносить", "err")
            return

        other_mode = "decrypt" if mode == "encrypt" else "encrypt"
        other = self.panes[other_mode]

        set_text(other.inp, data)

        carried_pwd = False

        if pane.pwd_var.get() and not other.pwd_var.get():
            other.pwd_var.set(pane.pwd_var.get())
            carried_pwd = True

        self.switch(other_mode)

        self.set_status(
            "Результат и пароль перенесены на соседнюю вкладку"
            if carried_pwd
            else "Результат перенесён на соседнюю вкладку",
            "ok",
        )

    def _flash_border(self, widget: tk.Text, color: str, ms: int = 800):
        """Кратко подсвечивает рамку поля: результат готов."""

        widget.configure(highlightbackground=color)

        self.root.after(
            ms,
            lambda: widget.configure(highlightbackground=C["border"]),
        )

    def do_action(self, mode: str):

        if self._busy:
            return

        pane = self.panes[mode]

        password = pane.pwd_var.get()
        source = get_text(pane.inp)

        if not source.strip():
            self.set_status("Введите текст", "err")
            return

        if not password:
            self.set_status("Введите пароль", "err")
            return

        func = encrypt_text if mode == "encrypt" else decrypt_text

        self._set_busy(pane, True)
        self.set_status("Выполняется (Argon2id)...", sticky=True)

        results: queue.Queue = queue.Queue()

        def worker():
            try:
                results.put(("ok", func(source, password)))
            except BaseException as exc:
                results.put(("err", exc))

        threading.Thread(target=worker, daemon=True).start()

        def poll():
            try:
                status, payload = results.get_nowait()
            except queue.Empty:
                self.root.after(40, poll)
                return

            self._finish_action(mode, status, payload)

        self.root.after(40, poll)

    def _finish_action(self, mode: str, status: str, payload):

        pane = self.panes[mode]

        self._set_busy(pane, False)

        if status == "ok":

            set_text(pane.out, payload)
            self._flash_border(pane.out, C["success"])

            self.set_status(
                "Текст зашифрован"
                if mode == "encrypt"
                else "Текст расшифрован",
                "ok",
            )

            return


        set_text(pane.out, "")

        exc = payload

        if isinstance(exc, RuntimeError):
            self.set_status(str(exc).splitlines()[0], "err")
            messagebox.showerror("Ошибка", str(exc))

        elif isinstance(exc, ValueError):
            self.set_status(str(exc), "err")

        else:
            self.set_status(f"Неожиданная ошибка: {exc}", "err")

    def _set_busy(self, pane, busy: bool):

        self._busy = busy

        if busy:
            pane.action_btn.set_text("Обработка...")
            pane.action_btn.set_enabled(False)
            pane.progress.pack(fill="x")
            pane.progress.start(12)

        else:
            pane.progress.stop()
            pane.progress.pack_forget()
            pane.action_btn.set_text(pane.action_label)
            pane.action_btn.set_enabled(True)

    def _build_about_page(self) -> tk.Frame:

        page = self._panel(self.container)

        text = tk.Text(
            page,
            wrap="word",
            bg=C["panel"],
            fg=C["fg"],
            insertbackground=C["accent"],
            selectbackground=C["accent_lo"],
            selectforeground="#ffffff",
            relief="flat",
            bd=0,
            highlightthickness=0,
            font=FONT_UI,
            padx=40,
            pady=30,
            cursor="arrow",
            spacing1=2,
            spacing3=2,
            tabs=(str(int(260 * self.scale)),),
        )

        scroll = ttk.Scrollbar(
            page,
            orient="vertical",
            command=text.yview,
            style="Polaris.Vertical.TScrollbar",
        )

        text.configure(yscrollcommand=scroll.set)

        scroll.pack(side="right", fill="y", padx=(0, 8), pady=8)
        text.pack(side="left", fill="both", expand=True)


        text.tag_configure("h1", font=FONT_H1, foreground=C["fg"],
                           spacing1=4, spacing3=6)
        text.tag_configure("h2", font=FONT_H2, foreground=C["accent"],
                           spacing1=22, spacing3=8)
        text.tag_configure("k", font=FONT_UI_B, foreground=C["fg_dim"])
        text.tag_configure("v", font=FONT_UI, foreground=C["fg"])
        text.tag_configure("dim", font=FONT_SMALL, foreground=C["fg_dim"])
        text.tag_configure("li", font=FONT_UI, foreground=C["fg"],
                           lmargin1=22, lmargin2=36)
        text.tag_configure("mono", font=FONT_MONO_S, foreground=C["success"],
                           background=C["mono_bg"], spacing1=3, spacing3=3)

        def add(tag, s):
            text.insert("end", s + "\n", tag)

        def h1(s): add("h1", s)

        def h2(s): add("h2", s)

        def p(s): add("v", s)

        def dim(s): add("dim", s)

        def li(s): add("li", "-  " + s)

        def mono(s): add("mono", "    " + s)

        def kv(k, v):
            text.insert("end", k + "\t", "k")
            text.insert("end", v + "\n", "v")


        h1(f"{APP_NAME}  v{APP_VERSION}")

        dim(
            "Кроссплатформенная утилита для симметричного "
            "шифрования текстовых сообщений"
        )

        h2("Что нового в версии 1.2")

        for s in (
            "Новое оформление «полярная ночь»: скруглённые кнопки, "
            "тонкие скроллбары, больше воздуха",
            "Иконка окна берётся из файла icon.png рядом с программой",
            "Тёмный заголовок окна в Windows и своя иконка в панели задач",
            "Подсказки в пустых полях",
            "Шкала надёжности пароля",
            "Кнопки подтверждают действие: «Скопировано», "
            "«Пароль скопирован»",
            "Рамка результата коротко подсвечивается, когда он готов",
            "Горячие клавиши и счётчик символов собраны в строке состояния",
            "Окно открывается по центру экрана",
            "Формат PX1 не изменился: сообщения из v1.0 и v1.1 "
            "расшифровываются в v1.2 и наоборот",
        ):
            li(s)

        h2("Что нового в версии 1.1")

        for s in (
            "Шифрование работает в фоне, окно не зависает",
            "Счётчики символов, оценка надёжности пароля",
            "Кнопка «Копировать пароль», улучшенный генератор",
            "Горячие клавиши, поддержка русской раскладки",
            "Результат доступен только для чтения",
            "При переносе результата переносится и пароль",
        ):
            li(s)

        h2("Общие сведения")

        kv("Название программы:", APP_NAME)
        kv("Текущая версия:", APP_VERSION)
        kv("Год выпуска:", APP_YEAR)
        kv("Дата первой сборки:", "сентябрь 2026")
        kv("Дата версии 1.2:", "октябрь 2026")
        kv("Статус:", "релиз")
        kv("Автор:", APP_AUTHOR)
        kv("Город автора:", "Тюмень, Россия")
        kv("Язык интерфейса:", "русский")
        kv("Лицензия:", "MIT")
        kv("Тип распространения:", "open source, freeware")

        h2("Технические сведения")

        kv("Язык программирования:", "Python 3.10+")
        kv("Графический интерфейс:", "Tkinter / Tcl-Tk")
        kv("Криптобиблиотеки:", "PyNaCl, argon2-cffi")
        kv("Необязательно:", "Pillow (чёткая иконка окна)")
        kv("Платформы:", "Windows, Linux, macOS")
        kv("Архитектура:", "однофайловая утилита")
        kv("Хранение данных:", "локально")

        h2("Назначение программы")

        p("POLARIS-X - настольная утилита для шифрования текстовых "
          "сообщений. Результат имеет формат:")

        mono("PX1.dGhpcy1pcy1qdXN0LW...")

        p("Для расшифрования требуется исходный пароль.")

        h2("Возможности")

        for s in (
            "Шифрование текста",
            "Расшифрование текста",
            "Тёмный интерфейс",
            "Три вкладки",
            "Копирование результата и пароля",
            "Вставка из буфера обмена",
            "Генератор паролей и оценка надёжности",
            "Показ и скрытие пароля",
            "Перенос результата между вкладками",
            "Проверка целостности сообщения",
            "Работа без сетевых запросов",
        ):
            li(s)

        h2("Горячие клавиши")

        kv("Ctrl+Enter", "выполнить действие на текущей вкладке")
        kv("Enter в поле пароля", "выполнить действие")
        kv("Ctrl+1 / Ctrl+2 / Ctrl+3", "переключить вкладку")
        kv(
            "Ctrl+C / V / X / A",
            "копировать, вставить, вырезать, выделить всё",
        )

        h2("Системные требования")

        kv("Операционная система:", "Windows 10/11, Linux, macOS")
        kv("Python:", "3.10 или новее")
        kv("Оперативная память:", "не менее 256 МБ")
        kv("Процессор:", "x86_64 или ARM64")
        kv("Дополнительно:", "Tkinter")

        h2("Установка")

        p("Установите зависимости:")
        mono("python -m pip install --upgrade pynacl argon2-cffi")

        p("Запустите программу:")
        mono("python polaris_x.py")

        p("Иконка окна: положите файл icon.png в ту же папку. "
          "Для более чёткой иконки (необязательно):")
        mono("python -m pip install --upgrade pillow")

        h2("Как пользоваться")

        p("Шифрование:")

        for s in (
            "Откройте вкладку «Шифрование».",
            "Введите пароль (или нажмите «Сгенерировать»).",
            "Введите текст.",
            "Нажмите «Зашифровать».",
            "Скопируйте результат.",
        ):
            li(s)

        p("Расшифрование:")

        for s in (
            "Откройте вкладку «Расшифрование».",
            "Вставьте строку PX1....",
            "Введите пароль.",
            "Нажмите «Расшифровать».",
        ):
            li(s)

        h2("Безопасность")

        for s in (
            "Для получения ключа используется Argon2id.",
            "Для шифрования используется XChaCha20-Poly1305.",
            "Используется случайная соль.",
            "Используется случайный nonce.",
            "Проверяется целостность шифротекста.",
            "Пароль не записывается в файл.",
            "Программа не требует сетевого соединения.",
        ):
            li(s)

        h2("Предупреждения")

        for s in (
            "Забытый пароль восстановить невозможно.",
            "Не редактируйте PX1-токен вручную.",
            "Используйте длинные и уникальные пароли.",
            "Не передавайте пароль вместе с шифротекстом.",
            "Оценка надёжности пароля примерная: это подсказка, "
            "а не гарантия.",
            "Скопированный пароль остаётся в буфере обмена, "
            "пока вы его не замените.",
        ):
            li(s)

        h2("Формат контейнера")

        mono("PX1.<Base64URL>")

        p("Внутри контейнера находятся заголовок, соль, nonce и "
          "зашифрованные данные вместе с authentication tag.")

        h2("Версия")

        kv("Версия формата:", "PX1 / version 1")
        kv("Версия приложения:", APP_VERSION)
        kv("Год:", APP_YEAR)

        text.insert("end", "\n\n")

        dim(f"(c) {APP_YEAR} {APP_NAME} | {APP_AUTHOR} | {APP_CITY} | Россия")

        text.configure(state="disabled")


        text.bind("<Button-1>", lambda e: text.focus_set())

        return page

    def _build_statusbar(self):

        bar = tk.Frame(self.root, bg=C["bg"], height=30)
        bar.pack(fill="x", side="bottom", padx=PAD, pady=(0, 12))
        bar.pack_propagate(False)

        self.status_dot = tk.Canvas(
            bar,
            width=10,
            height=10,
            bg=C["bg"],
            highlightthickness=0,
            bd=0,
        )

        self.status_dot.pack(side="left", padx=(2, 10))

        self._dot_id = self.status_dot.create_oval(
            1, 1, 9, 9,
            fill=C["fg_dim"],
            outline="",
        )

        self.status_label = tk.Label(
            bar,
            text="Готово",
            bg=C["bg"],
            fg=C["fg_dim"],
            font=FONT_SMALL,
            anchor="w",
        )

        self.status_label.pack(side="left", fill="both", expand=True)

        tk.Label(
            bar,
            text=f"v{APP_VERSION}",
            bg=C["bg"],
            fg=C["fg_dim"],
            font=FONT_SMALL,
        ).pack(side="right")

        tk.Label(
            bar,
            text="Ctrl+Enter: выполнить      Ctrl+1/2/3: вкладки",
            bg=C["bg"],
            fg=C["fg_dim"],
            font=FONT_SMALL,
        ).pack(side="right", padx=(0, 22))

    def set_status(
        self,
        message: str,
        kind: str = "",
        *,
        sticky: bool = False,
    ):
        """
        Строка состояния.

        Сообщения об успехе и нейтральные сами возвращаются к «Готово»
        через несколько секунд, ошибки остаются, пока не появится новое.
        """

        if self._status_timer is not None:
            self.root.after_cancel(self._status_timer)
            self._status_timer = None

        color = KIND_COLOR.get(kind, C["fg_dim"])

        self.status_label.configure(text=message, fg=color)
        self.status_dot.itemconfigure(self._dot_id, fill=color)

        if kind != "err" and not sticky:
            self._status_timer = self.root.after(7000, self._reset_status)

    def _reset_status(self):

        self._status_timer = None

        self.status_label.configure(text="Готово", fg=C["fg_dim"])
        self.status_dot.itemconfigure(self._dot_id, fill=C["fg_dim"])


def main():

    prepare_windows()

    root = tk.Tk()


    root.withdraw()

    init_fonts(root)

    app = PolarisXApp(root)

    apply_window_icon(root)
    style_windows_titlebar(root)
    app.center_window()

    root.deiconify()
    root.mainloop()


if __name__ == "__main__":
    main()

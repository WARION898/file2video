#!/usr/bin/env python3
"""file2video v3: произвольный файл -> видео -> файл, с расчётом на перекодирование YouTube.

Команды:
  encode  src dst [--block 8] [--width 1280] [--height 720] [--fps 30]
                  [--ecc 32] [--redundancy 2] [--packet-size 0] [--repeat 1]
                  [--password PWD] [--split-size 50M]
  decode  src out_dir [--password PWD]     (src - видео или ПАПКА с видео; --block не нужен)
  stress  src [--crf 23] [--preset fast] [--scale 1.0] [--keep]
                  [--inject-errors N] [--inject-cells 8] [--seed S] + опции encode
  info    video_или_папка                  (имя, размер, шифрование, часть, ECC, redundancy, блок)
  decode-url url out_dir [--password PWD] [--cookies-from-browser {chrome,firefox,edge}]
                                           (нужен yt-dlp)
  Прогресс (stderr) есть у encode/decode/stress/decode-url; отключается флагом --no-progress.

Зависимости: pip install opencv-python numpy reedsolo
  cryptography - только для --password; ffmpeg - для stress; yt-dlp - для decode-url.

Формат кадра (сетка cols x rows ячеек, ячейка = block x block пикселей):
  рамка 1 ячейка: верх - шахматка (белая на чётных), низ - (белая на нечётных),
                  лево/право - белая на чётных строках (по ней находится сетка и порог);
  заголовок (ячейки строк 1-4): биты 2x2 ячейки: frame_no(24) ecc(8) ppf(8) L(8) crc16(16);
  данные: биты ячеек, XOR с псевдослучайной гаммой (seed = frame_no).
Пакет (L байт) = RS( MAGIC(2) part(2) parts(2) id(4) total(4) plen(2) crc32(4) payload ) + ecc.
  part - номер части (с 1), parts - всего частей. (Пакеты v2 без part/parts тоже читаются.)
Поток части = FILE_MAGIC3 | part_size(8) | part_sha256(32) | file_size(8) | file_sha256(32)
              | namelen(2) | name | data
  с --password: ENC_MAGIC | salt(16) | nonce(12) | AES-GCM(поток)   (ключ: scrypt)
Порядок пакетов: redundancy проходов, в каждом свой случайный порядок (interleaving).
"""
import argparse
import binascii
import hashlib
import importlib.util
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib

import cv2
import numpy as np

try:
    from reedsolo import RSCodec, ReedSolomonError
except ImportError:
    sys.exit("Не установлен reedsolo: python -m pip install reedsolo")

FILE_MAGIC = b"F2V2"     # поток v2 (читается для совместимости)
FILE_MAGIC3 = b"F2V3"
ENC_MAGIC = b"F2E1"
PKT_MAGIC2 = b"\xf2\x56"  # пакет v2: заголовок 16 байт
PKT_MAGIC3 = b"\xf2\x57"  # пакет v3: заголовок 20 байт (+ part, parts)
PKT_HDR = 20
PKT_HDR_MIN = 16
HDR_BITS = 64
HDR_ROWS = 4            # ячеек под заголовок кадра
DATA_ROW0 = 1 + HDR_ROWS
MIN_COLS, MIN_ROWS = 66, 16
VIDEO_EXT = (".mkv", ".mp4")


# ---------------------------------------------------------------- утилиты

def parse_size(text):
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([KMG]?)(?:I?B)?\s*", str(text).upper())
    if not m:
        raise argparse.ArgumentTypeError(f"неверный размер {text!r} (примеры: 500K, 50M, 1G)")
    n = int(float(m.group(1)) * {"": 1, "K": 1 << 10, "M": 1 << 20, "G": 1 << 30}[m.group(2)])
    if n < 1:
        raise argparse.ArgumentTypeError("размер должен быть больше нуля")
    return n


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for part in iter(lambda: f.read(1 << 20), b""):
            h.update(part)
    return h.hexdigest()


def part_path(dst, i):
    base, ext = os.path.splitext(dst)
    return f"{base}.part{i}{ext}"


def safe_name(name):
    name = name.replace("\\", "/").split("/")[-1].strip()
    return name if name not in ("", ".", "..") else "restored.bin"


PROGRESS = True


class Progress:
    """Строка прогресса в stderr (возврат каретки), обновляется не чаще раза в секунду."""

    def __init__(self, total, prefix=""):
        self.total = total if total and total > 0 else None
        self.prefix = prefix
        self.last = 0.0

    def _text(self, n, extra):
        if self.total:
            s = f"{self.prefix}Кадр {n}/{self.total} ({100.0 * n / self.total:.1f}%)"
        else:
            s = f"{self.prefix}Кадр {n}"
        return s + (f", {extra}" if extra else "")

    def update(self, n, extra=""):
        if not PROGRESS:
            return
        now = time.monotonic()
        if now - self.last < 1.0:
            return
        self.last = now
        sys.stderr.write("\r" + self._text(n, extra).ljust(70))
        sys.stderr.flush()

    def done(self, n, extra=""):
        if not PROGRESS:
            return
        sys.stderr.write("\r" + self._text(n, extra).ljust(70) + "\n")
        sys.stderr.flush()


# ---------------------------------------------------------------- шифрование

_KEYS = {}


def _crypto():
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    except ImportError:
        sys.exit("Для --password нужен cryptography: python -m pip install cryptography")
    return AESGCM, Scrypt, InvalidTag


def derive_key(password, salt):
    k = (password, salt)
    if k not in _KEYS:
        _, Scrypt, _ = _crypto()
        _KEYS[k] = Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(password.encode("utf-8"))
    return _KEYS[k]


def encrypt_stream(stream, key, salt):
    AESGCM, _, _ = _crypto()
    nonce = os.urandom(12)
    return ENC_MAGIC + salt + nonce + AESGCM(key).encrypt(nonce, stream, ENC_MAGIC)


# ---------------------------------------------------------------- геометрия

def grid_dims(width, height, block):
    return (width // block) // 2 * 2, (height // block) // 2 * 2


def capacity_bytes(cols, rows):
    return ((rows - DATA_ROW0 - 1) * (cols - 2)) // 8


def keystream(n, seed):
    z = np.arange(n, dtype=np.uint32) + np.uint32((seed * 0x9E3779B1) & 0xFFFFFFFF)
    z ^= z >> np.uint32(16)
    z *= np.uint32(0x85EBCA6B)
    z ^= z >> np.uint32(13)
    z *= np.uint32(0xC2B2AE35)
    z ^= z >> np.uint32(16)
    return (z >> np.uint32(8)).astype(np.uint8)


def border_cells(cols, rows):
    m = np.zeros((rows, cols), np.uint8)
    m[0::2, 0] = 1
    m[0::2, cols - 1] = 1
    m[0, :] = 0
    m[0, 0::2] = 1
    m[rows - 1, :] = 0
    m[rows - 1, 1::2] = 1
    return m


# ---------------------------------------------------------------- пакеты и поток

def build_stream(data, name, file_size, file_sha):
    nm = name.encode("utf-8")
    return (FILE_MAGIC3 + struct.pack(">Q", len(data)) + hashlib.sha256(data).digest()
            + struct.pack(">Q", file_size) + file_sha + struct.pack(">H", len(nm)) + nm + data)


def parse_stream(stream):
    """-> (info, ошибка)"""
    magic = stream[:4]
    if magic == FILE_MAGIC3 and len(stream) >= 86:
        psize = struct.unpack(">Q", stream[4:12])[0]
        psha = stream[12:44]
        fsize = struct.unpack(">Q", stream[44:52])[0]
        fsha = stream[52:84]
        nlen = struct.unpack(">H", stream[84:86])[0]
        off = 86 + nlen
        name = stream[86:off]
    elif magic == FILE_MAGIC and len(stream) >= 46:
        psize = fsize = struct.unpack(">Q", stream[4:12])[0]
        psha = fsha = stream[12:44]
        nlen = struct.unpack(">H", stream[44:46])[0]
        off = 46 + nlen
        name = stream[46:off]
    else:
        return None, "заголовок файла повреждён"
    data = stream[off:off + psize]
    if len(data) != psize or hashlib.sha256(data).digest() != psha:
        return None, "sha256 не совпал"
    return dict(name=safe_name(name.decode("utf-8", "replace")), data=data,
                file_size=fsize, file_sha=fsha), None


def make_packet(part, parts, pid, total, chunk, psize, rsc):
    body = chunk + b"\0" * (psize - len(chunk))
    meta = struct.pack(">HHIIH", part, parts, pid, total, len(chunk))
    crc = zlib.crc32(meta + body) & 0xFFFFFFFF
    return bytes(rsc.encode(PKT_MAGIC3 + meta + struct.pack(">I", crc) + body))


def parse_packet(msg):
    """-> (part, parts, id, total, chunk) или None"""
    msg = bytes(msg)
    if msg[:2] == PKT_MAGIC3 and len(msg) > PKT_HDR:
        meta, crc, body = msg[2:16], struct.unpack(">I", msg[16:20])[0], msg[20:]
        part, parts, pid, total, plen = struct.unpack(">HHIIH", meta)
    elif msg[:2] == PKT_MAGIC2 and len(msg) > PKT_HDR_MIN:
        meta, crc, body = msg[2:12], struct.unpack(">I", msg[12:16])[0], msg[16:]
        part, parts = 1, 1
        pid, total, plen = struct.unpack(">IIH", meta)
    else:
        return None
    if plen > len(body) or (zlib.crc32(meta + body) & 0xFFFFFFFF) != crc:
        return None
    return part, parts, pid, total, body[:plen]


def choose_layout(cap, ecc, packet_size):
    """-> (пакетов в кадре, длина пакета L, полезных байт P)"""
    if not 2 <= ecc <= 200:
        sys.exit("--ecc должен быть от 2 до 200")
    if packet_size:
        psize = packet_size
        plen = PKT_HDR + psize + ecc
        if plen > 255:
            sys.exit(f"--packet-size слишком велик: максимум {255 - PKT_HDR - ecc} при --ecc {ecc}")
        ppf = cap // plen
    else:
        ppf = max(1, -(-cap // 255))
        plen = min(255, cap // ppf)
        psize = plen - PKT_HDR - ecc
    if psize < 16 or ppf < 1:
        sys.exit("Кадр слишком мал для пакета: уменьшите --block/--ecc или увеличьте --width/--height")
    return ppf, plen, psize


# ---------------------------------------------------------------- кодирование

def render_frame(base, frame_no, raw, ecc, ppf, plen, cols, rows, block):
    m = base.copy()
    head = frame_no.to_bytes(3, "big") + bytes([ecc, ppf, plen])
    head += struct.pack(">H", binascii.crc_hqx(head, 0))
    nb = (cols - 2) // 2
    grid = np.zeros(2 * nb, np.uint8)
    grid[:HDR_BITS] = np.unpackbits(np.frombuffer(head, np.uint8))
    m[1:1 + HDR_ROWS, 1:1 + 2 * nb] = np.kron(grid.reshape(2, nb), np.ones((2, 2), np.uint8))

    cap = capacity_bytes(cols, rows)
    data = np.frombuffer(raw.ljust(cap, b"\0"), np.uint8) ^ keystream(cap, frame_no)
    bits = np.zeros((rows - DATA_ROW0 - 1) * (cols - 2), np.uint8)
    bits[:cap * 8] = np.unpackbits(data)
    m[DATA_ROW0:rows - 1, 1:cols - 1] = bits.reshape(rows - DATA_ROW0 - 1, cols - 2)
    return np.kron(m * 255, np.ones((block, block), np.uint8)).astype(np.uint8)


def header_packets(stream, psize, total):
    """Сколько первых пакетов занимает заголовок потока (их кладём в начало видео для быстрого info)."""
    if stream[:4] == FILE_MAGIC3:
        n = -(-(86 + struct.unpack(">H", stream[84:86])[0]) // psize)
    else:
        n = 1
    return min(max(n, 1), total)


def encode_stream(stream, dst, part, parts, block, width, height, fps, ecc, redundancy,
                  packet_size, repeat):
    cols, rows = grid_dims(width, height, block)
    if cols < MIN_COLS or rows < MIN_ROWS:
        sys.exit(f"Сетка {cols}x{rows} слишком мала (нужно минимум {MIN_COLS}x{MIN_ROWS}): "
                 "уменьшите --block или увеличьте --width/--height")
    cap = capacity_bytes(cols, rows)
    ppf, plen, psize = choose_layout(cap, ecc, packet_size)

    chunks = [stream[i:i + psize] for i in range(0, len(stream), psize)]
    total = len(chunks)
    rsc = RSCodec(ecc)
    packets = [make_packet(part, parts, i, total, c, psize, rsc) for i, c in enumerate(chunks)]

    head_n = header_packets(stream, psize, total)
    order = []
    for j in range(redundancy):
        ids = list(range(head_n, total)) if j == 0 else list(range(total))
        random.Random(1000 + j).shuffle(ids)
        order += (list(range(head_n)) + ids) if j == 0 else ids
    frames = -(-len(order) // ppf)
    if frames >= 1 << 24:
        sys.exit("Часть слишком большая для одного видео: уменьшите --split-size")

    w_px, h_px = cols * block, rows * block
    codec = "mp4v" if dst.lower().endswith(".mp4") else "FFV1"
    writer = cv2.VideoWriter(dst, cv2.VideoWriter_fourcc(*codec), fps, (w_px, h_px))
    if not writer.isOpened():
        sys.exit("Не удалось открыть VideoWriter (нужен OpenCV с FFmpeg и кодеком mp4v/FFV1)")
    base = border_cells(cols, rows)
    prog = Progress(frames, f"Часть {part}/{parts}: " if parts > 1 else "")
    for k in range(frames):
        raw = b"".join(packets[i] for i in order[k * ppf:(k + 1) * ppf])
        img = render_frame(base, k, raw, ecc, ppf, plen, cols, rows, block)
        bgr = cv2.cvtColor(img, cv2.COLOR_GRAY2BGR)
        for _ in range(repeat):
            writer.write(bgr)
        prog.update(k + 1)
    writer.release()
    prog.done(frames)
    label = f"Часть {part}/{parts}: " if parts > 1 else ""
    print(f"{label}Готово: {dst}\n"
          f"  видео {w_px}x{h_px}, {frames * repeat} кадров ({frames * repeat / fps:.1f} c), блок {block}px\n"
          f"  пакетов {total} x{redundancy}, по {ppf} в кадре, {psize} байт данных + {ecc} ECC на пакет\n"
          f"  размер потока {len(stream)} байт")


def encode(src, dst, block, width, height, fps, ecc, redundancy, packet_size, repeat=1,
           password=None, split_size=None):
    """-> список созданных видеофайлов"""
    if not os.path.isfile(src):
        sys.exit(f"Файл не найден: {src}")
    if redundancy < 1:
        sys.exit("--redundancy должен быть >= 1")
    size = os.path.getsize(src)
    parts = 1 if not split_size or size <= split_size else -(-size // split_size)
    if parts > 65535:
        sys.exit(f"Получилось {parts} частей (максимум 65535): увеличьте --split-size")
    name = os.path.basename(src)
    file_sha = bytes.fromhex(sha256_file(src))
    salt = os.urandom(16) if password else None
    key = derive_key(password, salt) if password else None

    outs = []
    with open(src, "rb") as f:
        for i in range(1, parts + 1):
            data = f.read(split_size) if parts > 1 else f.read()
            stream = build_stream(data, name, size, file_sha)
            if password:
                stream = encrypt_stream(stream, key, salt)
            out = dst if parts == 1 else part_path(dst, i)
            encode_stream(stream, out, i, parts, block, width, height, fps, ecc, redundancy,
                          packet_size, repeat)
            outs.append(out)
    if parts > 1:
        print(f"\nСоздано частей: {parts}. Для восстановления: decode <папка с частями> <out_dir>")
    return outs


# ---------------------------------------------------------------- декодирование

def crop_content(gray):
    thr = np.percentile(gray, 99) * 0.5
    mask = gray > thr
    xs = np.flatnonzero(mask.any(axis=0))
    ys = np.flatnonzero(mask.any(axis=1))
    if len(xs) < 32 or len(ys) < 32:
        return None
    return np.ascontiguousarray(gray[ys[0]:ys[-1] + 1, xs[0]:xs[-1] + 1])


def detect_dim(profile):
    p = profile.astype(np.float32)
    p -= p.mean()
    spec = np.abs(np.fft.rfft(p))
    spec[:4] = 0
    return int(np.argmax(spec)) * 2


def cell_means(g, cols, rows):
    a = cv2.resize(g, (cols * 4, rows * 4), interpolation=cv2.INTER_AREA).astype(np.float32)
    return a.reshape(rows, 4, cols, 4)[:, 1:3, :, 1:3].mean(axis=(1, 3))


def read_header(m, cols, rows):
    wv, bv = m[0, 0::2].mean(), m[0, 1::2].mean()
    if wv - bv < 40:
        return None
    thr = (wv + bv) / 2
    nb = (cols - 2) // 2
    hb = m[1:1 + HDR_ROWS, 1:1 + 2 * nb].reshape(2, 2, nb, 2).mean(axis=(1, 3)) > thr
    raw = np.packbits(hb.reshape(-1)[:HDR_BITS].astype(np.uint8)).tobytes()
    if binascii.crc_hqx(raw[:6], 0) != struct.unpack(">H", raw[6:8])[0]:
        return None
    frame_no, ecc, ppf, plen = int.from_bytes(raw[:3], "big"), raw[3], raw[4], raw[5]
    if plen - PKT_HDR_MIN - ecc < 1 or ppf < 1 or ppf * plen > capacity_bytes(cols, rows):
        return None
    return thr, frame_no, ecc, ppf, plen


def analyze_frame(gray, cached):
    """-> (geometry, frame_no, ecc, ppf, plen, slots) или None"""
    g = crop_content(gray)
    if g is None:
        return None
    h, w = g.shape
    cands = [(detect_dim(g[1:3, :].mean(axis=0)), detect_dim(g[:, 1:3].mean(axis=1)))]
    if cached and cached not in cands:
        cands.append(cached)
    for cols, rows in cands:
        if cols < MIN_COLS or rows < MIN_ROWS or cols > w or rows > h:
            continue
        m = cell_means(g, cols, rows)
        hd = read_header(m, cols, rows)
        if hd is None:
            continue
        thr, frame_no, ecc, ppf, plen = hd
        cap = capacity_bytes(cols, rows)
        bits = (m[DATA_ROW0:rows - 1, 1:cols - 1] > thr).reshape(-1)[:cap * 8].astype(np.uint8)
        data = np.packbits(bits) ^ keystream(cap, frame_no)
        slots = [bytes(data[i * plen:(i + 1) * plen]) for i in range(ppf)]
        return (cols, rows), frame_no, ecc, ppf, plen, slots
    return None


def _accumulate(stats_out, st, unique):
    if stats_out is not None:
        for k, v in st.items():
            stats_out[k] = stats_out.get(k, 0) + v
        stats_out["unique"] = stats_out.get("unique", 0) + unique


def decode_video(src, password=None, stats_out=None):
    """Декодирует одно видео. -> dict(name, data, part, parts, file_size, file_sha) или None"""
    cap = cv2.VideoCapture(src)
    if not cap.isOpened():
        print("ОШИБКА: не удалось открыть видео", file=sys.stderr)
        return None
    st = dict(frames=0, bad_frames=0, repeat_frames=0, slots=0, empty=0,
              rs_fail=0, rs_fixed=0, rs_symbols=0, crc_fail=0, dups=0)
    packets, ident, cached, seen, codecs = {}, None, None, set(), {}
    need_password = False
    prog = Progress(int(cap.get(cv2.CAP_PROP_FRAME_COUNT)))
    while not need_password:
        ok, frame = cap.read()
        if not ok:
            break
        st["frames"] += 1
        prog.update(st["frames"], f"пакетов собрано: {len(packets)}")
        res = analyze_frame(cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY), cached)
        if res is None:
            st["bad_frames"] += 1
            continue
        cached, frame_no, ecc, ppf, plen, slots = res
        if frame_no in seen:
            st["repeat_frames"] += 1
        seen.add(frame_no)
        rsc = codecs.setdefault(ecc, RSCodec(ecc))
        for slot in slots:
            if not any(slot):
                st["empty"] += 1
                continue
            st["slots"] += 1
            try:
                out = rsc.decode(slot)
            except ReedSolomonError:
                st["rs_fail"] += 1
                continue
            msg, errata = (out[0], out[2]) if isinstance(out, tuple) else (out, [])
            pk = parse_packet(msg)
            if pk is None:
                st["crc_fail"] += 1
                continue
            part, parts, pid, total, chunk = pk
            if ident is None:
                ident = (part, parts, total)
            elif (part, parts, total) != ident:
                st["crc_fail"] += 1
                continue
            if errata is not None and len(errata) > 0:
                st["rs_fixed"] += 1
                st["rs_symbols"] += len(errata)
            if pid in packets:
                st["dups"] += 1
            else:
                packets[pid] = chunk
                if pid == 0 and chunk[:4] == ENC_MAGIC and not password:
                    need_password = True
                    break
    cap.release()
    prog.done(st["frames"], f"пакетов собрано: {len(packets)}")
    _accumulate(stats_out, st, len(packets))

    if need_password:
        print("ОШИБКА: видео зашифровано, укажите пароль: --password \"...\"", file=sys.stderr)
        return None
    total = ident[2] if ident else 0
    print(f"Кадров прочитано: {st['frames']} (нераспознано: {st['bad_frames']}, "
          f"повторов номера: {st['repeat_frames']})\n"
          f"Пакетов в кадрах: {st['slots']} (пустых слотов: {st['empty']})\n"
          f"  RS не смог исправить: {st['rs_fail']}\n"
          f"  не сошлись CRC/заголовок: {st['crc_fail']}\n"
          f"  исправлено RS: {st['rs_fixed']} пакетов ({st['rs_symbols']} символов)\n"
          f"  дублей склеено: {st['dups']}\n"
          f"Уникальных пакетов: {len(packets)}" + (f" из {total}" if total else ""))
    if not total:
        if st["slots"]:
            print("ОШИБКА: ни один пакет не удалось восстановить (слишком много ошибок: "
                  "увеличьте --ecc или --block).", file=sys.stderr)
        else:
            print("ОШИБКА: ни одного пакета не получено (не найдена преамбула кадров).", file=sys.stderr)
        return None
    missing = [i for i in range(total) if i not in packets]
    if missing:
        shown = ", ".join(map(str, missing[:50])) + (" ..." if len(missing) > 50 else "")
        print(f"ОШИБКА: не хватает {len(missing)} пакетов (packet_id): {shown}\n"
              "Данные не записаны.", file=sys.stderr)
        return None

    stream = b"".join(packets[i] for i in range(total))
    if stream[:4] == ENC_MAGIC:
        if not password:
            print("ОШИБКА: видео зашифровано, укажите пароль: --password \"...\"", file=sys.stderr)
            return None
        if len(stream) < 4 + 16 + 12 + 16:
            print("ОШИБКА: заголовок шифрования повреждён.", file=sys.stderr)
            return None
        _, _, InvalidTag = _crypto()
        AESGCM = _crypto()[0]
        key = derive_key(password, stream[4:20])
        try:
            stream = AESGCM(key).decrypt(stream[20:32], stream[32:], ENC_MAGIC)
        except InvalidTag:
            print("ОШИБКА: неверный пароль (данные не расшифровались).", file=sys.stderr)
            return None
    elif password:
        print("Предупреждение: видео не зашифровано, --password проигнорирован.")
    info, err = parse_stream(stream)
    if err:
        print(f"ОШИБКА: {err}. Данные не записаны.", file=sys.stderr)
        return None
    info["part"], info["parts"] = ident[0], ident[1]
    return info


def write_output(out_dir, name, data):
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, name)
    with open(out, "wb") as f:
        f.write(data)
    print(f"Готово: {out} ({len(data)} байт, sha256 совпал)")
    return out


def decode_folder(src, out_dir, stats_out, password):
    videos = sorted(f for f in os.listdir(src)
                    if f.lower().endswith(VIDEO_EXT) and os.path.isfile(os.path.join(src, f)))
    if not videos:
        print("ОШИБКА: в папке нет видео (.mkv/.mp4).", file=sys.stderr)
        return None
    os.makedirs(out_dir, exist_ok=True)
    groups, failed, temps, outputs, bad = {}, [], [], [], False
    try:
        for f in videos:
            print(f"\n=== {f}")
            info = decode_video(os.path.join(src, f), password, stats_out)
            if info is None:
                failed.append(f)
                continue
            g = groups.setdefault(info["file_sha"], dict(name=info["name"], parts=info["parts"],
                                                         size=info["file_size"], got={}))
            if info["parts"] != g["parts"]:
                print(f"ОШИБКА: {f}: число частей не совпадает с другими видео этого файла.",
                      file=sys.stderr)
                failed.append(f)
                continue
            if info["part"] in g["got"]:
                print(f"Часть {info['part']} уже получена из другого видео, {f} пропущено.")
                continue
            tmp = os.path.join(out_dir, f".f2v_{info['file_sha'].hex()[:12]}.part{info['part']}.tmp")
            with open(tmp, "wb") as fh:
                fh.write(info["data"])
            temps.append(tmp)
            g["got"][info["part"]] = tmp
            del info

        print()
        for fsha, g in groups.items():
            missing = [i for i in range(1, g["parts"] + 1) if i not in g["got"]]
            if missing:
                print(f"ОШИБКА: «{g['name']}»: не хватает частей {missing} из {g['parts']} "
                      f"(получено {len(g['got'])}). Файл не записан.", file=sys.stderr)
                bad = True
                continue
            out = os.path.join(out_dir, g["name"])
            if out in outputs:
                base, ext = os.path.splitext(out)
                out = f"{base}_{fsha.hex()[:6]}{ext}"
            h, total = hashlib.sha256(), 0
            with open(out, "wb") as fo:
                for i in range(1, g["parts"] + 1):
                    with open(g["got"][i], "rb") as fi:
                        for blk in iter(lambda: fi.read(1 << 20), b""):
                            fo.write(blk)
                            h.update(blk)
                            total += len(blk)
            if h.digest() != fsha or total != g["size"]:
                print(f"ОШИБКА: «{g['name']}»: итоговый sha256 не совпал. Файл удалён.", file=sys.stderr)
                os.remove(out)
                bad = True
                continue
            print(f"Готово: {out} ({total} байт, собран из {g['parts']} частей, sha256 совпал)"
                  if g["parts"] > 1 else f"Готово: {out} ({total} байт, sha256 совпал)")
            outputs.append(out)
    finally:
        for t in temps:
            try:
                os.remove(t)
            except OSError:
                pass
    if failed:
        print(f"Предупреждение: не декодированы видео: {', '.join(failed)}", file=sys.stderr)
    return None if bad or not outputs else outputs[0]


def decode(src, out_dir, block=None, stats_out=None, password=None):
    """src - видео или папка с видео. -> путь восстановленного файла или None"""
    if os.path.isdir(src):
        return decode_folder(src, out_dir, stats_out, password)
    info = decode_video(src, password, stats_out)
    if info is None:
        return None
    if info["parts"] > 1:
        print(f"ОШИБКА: это часть {info['part']} из {info['parts']} файла «{info['name']}». "
              "Укажите папку со всеми частями вместо одного видео.", file=sys.stderr)
        return None
    return write_output(out_dir, info["name"], info["data"])


INFO_MIN, INFO_MAX = 10, 120


def stream_head(packets):
    out, i = b"", 0
    while i in packets:
        out += packets[i]
        i += 1
    return out


def parse_head(head):
    """Начало потока -> dict(encrypted, name, part_size, file_size) или None, если данных мало."""
    if head[:4] == ENC_MAGIC:
        return dict(encrypted=True)
    if head[:4] == FILE_MAGIC3 and len(head) >= 86:
        nlen = struct.unpack(">H", head[84:86])[0]
        if len(head) >= 86 + nlen:
            return dict(encrypted=False, name=safe_name(head[86:86 + nlen].decode("utf-8", "replace")),
                        part_size=struct.unpack(">Q", head[4:12])[0],
                        file_size=struct.unpack(">Q", head[44:52])[0])
    if head[:4] == FILE_MAGIC and len(head) >= 46:
        nlen = struct.unpack(">H", head[44:46])[0]
        if len(head) >= 46 + nlen:
            size = struct.unpack(">Q", head[4:12])[0]
            return dict(encrypted=False, name=safe_name(head[46:46 + nlen].decode("utf-8", "replace")),
                        part_size=size, file_size=size)
    return None


def probe_video(path):
    """Читает только первые кадры. -> dict (ok=False, если кадры не распознаны) или None."""
    cap = cv2.VideoCapture(path)
    if not cap.isOpened():
        return None
    n_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
    vsize = (int(cap.get(cv2.CAP_PROP_FRAME_WIDTH)), int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT)))
    packets, ident, cached, nos, codecs = {}, None, None, [], {}
    geom = ecc = ppf = cell = None
    scanned = 0
    while scanned < INFO_MAX:
        ok, frame = cap.read()
        if not ok:
            break
        scanned += 1
        gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
        res = analyze_frame(gray, cached)
        if res is None:
            nos.append(None)
        else:
            cached, frame_no, e, p, plen, slots = res
            nos.append(frame_no)
            if geom is None:
                geom, ecc, ppf = cached, e, p
                g = crop_content(gray)
                cell = g.shape[1] / cached[0] if g is not None else None
            rsc = codecs.setdefault(e, RSCodec(e))
            for slot in slots:
                if not any(slot):
                    continue
                try:
                    out = rsc.decode(slot)
                except ReedSolomonError:
                    continue
                pk = parse_packet(out[0] if isinstance(out, tuple) else out)
                if pk is None:
                    continue
                part, parts, pid, total, chunk = pk
                if ident is None:
                    ident = (part, parts, total)
                elif (part, parts, total) != ident:
                    continue
                packets.setdefault(pid, chunk)
        if scanned >= INFO_MIN and ident and parse_head(stream_head(packets)):
            break
    cap.release()
    if geom is None:
        return dict(ok=False, frames=n_frames, vsize=vsize)

    seq = [n for n in nos if n is not None]
    run = 1
    while run < len(seq) and seq[run] == seq[0]:
        run += 1
    part, parts, total = ident if ident else (None, None, None)
    redundancy = None
    if run < len(seq) and n_frames > 0 and total:
        redundancy = max(1, round(n_frames / run * ppf / total))
    return dict(ok=True, frames=n_frames, vsize=vsize, ecc=ecc, ppf=ppf, grid=geom, cell=cell,
                part=part, parts=parts, total=total, redundancy=redundancy,
                psize=max((len(c) for c in packets.values()), default=0),
                head=parse_head(stream_head(packets)))


def describe(r):
    """-> dict строк для вывода"""
    d = dict(name="?", size="?", part_size="?", enc="?", part="?", ecc="?", red="?", block="?")
    if not r or not r.get("ok"):
        return {k: "—" for k in d}
    h = r["head"]
    if h and h["encrypted"]:
        d["enc"], d["name"] = "да", "(зашифровано)"
        if r["total"] and r["psize"]:
            d["size"] = f"≈{max(0, r['total'] * r['psize'] - 134)}"
    elif h:
        d.update(enc="нет", name=h["name"], size=str(h["file_size"]), part_size=str(h["part_size"]))
    if r["part"]:
        d["part"] = f"{r['part']} из {r['parts']}"
    d["ecc"] = str(r["ecc"])
    if r["redundancy"]:
        d["red"] = f"≈{r['redundancy']}"
    if r["cell"]:
        d["block"] = f"{round(r['cell'], 1):g}px"
    return d


def info(src):
    if os.path.isdir(src):
        videos = sorted(os.path.join(src, f) for f in os.listdir(src)
                        if f.lower().endswith(VIDEO_EXT) and os.path.isfile(os.path.join(src, f)))
        if not videos:
            print("ОШИБКА: в папке нет видео (.mkv/.mp4).", file=sys.stderr)
            return 1
    elif os.path.isfile(src):
        videos = [src]
    else:
        print(f"ОШИБКА: не найдено: {src}", file=sys.stderr)
        return 1
    probes = [(os.path.basename(v), probe_video(v)) for v in videos]
    recognized = sum(1 for _, r in probes if r and r.get("ok"))

    if os.path.isfile(src):
        r = probes[0][1]
        if not recognized:
            print("ОШИБКА: кадры file2video не распознаны (это не наше видео или оно повреждено).",
                  file=sys.stderr)
            return 1
        d = describe(r)
        print(f"Видео:        {probes[0][0]} ({r['vsize'][0]}x{r['vsize'][1]}, кадров: {r['frames'] or '?'})\n"
              f"Имя файла:    {d['name']}\n"
              f"Размер:       {d['size']} байт" + (f" (в этой части: {d['part_size']})" if d['part_size'] != "?" else "") + "\n"
              f"Шифрование:   {d['enc']}\n"
              f"Часть:        {d['part']}\n"
              f"ECC:          {d['ecc']} символов на пакет\n"
              f"Redundancy:   {d['red']}\n"
              f"Блок:         {d['block']} (сетка {r['grid'][0]}x{r['grid'][1]}, по {r['ppf']} пакетов в кадре)")
        notes(r, d)
        return 0

    head = ["Видео", "Имя файла", "Размер", "В части", "Шифр.", "Часть", "ECC", "Redund.", "Блок"]
    rows = []
    for name, r in probes:
        d = describe(r)
        shown = name if len(name) <= 32 else name[:31] + "…"
        nm = d["name"] if len(d["name"]) <= 32 else d["name"][:31] + "…"
        rows.append([shown, nm, d["size"], d["part_size"], d["enc"], d["part"], d["ecc"], d["red"], d["block"]])
    widths = [max(len(x[i]) for x in [head] + rows) for i in range(len(head))]
    for line in [head] + rows:
        print("  ".join(c.ljust(w) for c, w in zip(line, widths)).rstrip())
    unknown = [n for n, r in probes if not (r and r.get("ok"))]
    if unknown:
        print(f"\nНе распознаны: {', '.join(unknown)}")
    if any(r and r.get("ok") and describe(r)["name"] == "?" for _, r in probes):
        print("\n? - имя и размер не найдены в первых кадрах (видео создано старой версией); "
              "полный decode их восстановит.")
    if any(r and r.get("ok") and r["head"] and r["head"]["encrypted"] for _, r in probes):
        print("≈ - оценка по числу пакетов; имя и точный размер скрыты шифрованием.")
    print("Блок указан в пикселях самого видео (если оно масштабировалось, он меньше исходного).")
    return 0 if recognized else 1


def notes(r, d):
    if d["name"] == "?":
        print("\nИмя и размер не найдены в первых кадрах (видео создано старой версией); "
              "полный decode их восстановит.")
    if r["head"] and r["head"]["encrypted"]:
        print("\nВидео зашифровано: имя и точный размер скрыты, размер - оценка по числу пакетов.")


# ---------------------------------------------------------------- stress / url

def find_ffmpeg():
    path = shutil.which("ffmpeg")
    if path:
        return path
    try:
        import imageio_ffmpeg
        return imageio_ffmpeg.get_ffmpeg_exe()
    except Exception:
        return None


def inject_errors(src, dst, a):
    """Инвертирует a.inject_cells ячеек данных в a.inject_errors случайных кадрах.
    Рамка и заголовок кадра не затрагиваются. -> (кадров затронуто, ячеек испорчено)"""
    cols, rows = grid_dims(a.width, a.height, a.block)
    ppf, plen, _ = choose_layout(capacity_bytes(cols, rows), a.ecc, a.packet_size)
    used_bits = ppf * plen * 8          # только ячейки, где лежат пакеты
    dcols = cols - 2
    rng = random.Random(a.seed)

    vc = cv2.VideoCapture(src)
    n_frames = int(vc.get(cv2.CAP_PROP_FRAME_COUNT))
    if n_frames <= 0:
        n_frames = 0
        while vc.grab():
            n_frames += 1
        vc.release()
        vc = cv2.VideoCapture(src)
    hit = set(rng.sample(range(n_frames), min(a.inject_errors, n_frames)))
    fps = vc.get(cv2.CAP_PROP_FPS) or a.fps
    writer = None
    cells = 0
    idx = 0
    while True:
        ok, frame = vc.read()
        if not ok:
            break
        if writer is None:
            h, w = frame.shape[:2]
            writer = cv2.VideoWriter(dst, cv2.VideoWriter_fourcc(*"FFV1"), fps, (w, h))
        if idx in hit:
            h, w = frame.shape[:2]
            for bit in rng.sample(range(used_bits), min(a.inject_cells, used_bits)):
                r, c = DATA_ROW0 + bit // dcols, 1 + bit % dcols
                y0, y1 = round(r * h / rows), round((r + 1) * h / rows)
                x0, x1 = round(c * w / cols), round((c + 1) * w / cols)
                frame[y0:y1, x0:x1] = 255 - frame[y0:y1, x0:x1]
                cells += 1
        writer.write(frame)
        idx += 1
    vc.release()
    if writer is not None:
        writer.release()
    return len(hit), cells


def stress(a):
    ff = find_ffmpeg()
    if not ff:
        sys.exit("ffmpeg не найден. Установите ffmpeg и добавьте в PATH "
                 "(или: python -m pip install imageio-ffmpeg).")
    tmp = tempfile.mkdtemp(prefix="f2v_stress_")
    try:
        d_ll, d_rc = os.path.join(tmp, "lossless"), os.path.join(tmp, "recoded")
        os.makedirs(d_ll)
        os.makedirs(d_rc)
        outs = encode(a.src, os.path.join(d_ll, "video.mkv"), a.block, a.width, a.height, a.fps,
                      a.ecc, a.redundancy, a.packet_size, a.repeat, a.password, a.split_size)
        recoded = []
        for o in outs:
            r = os.path.join(d_rc, os.path.splitext(os.path.basename(o))[0] + ".mp4")
            cmd = [ff, "-y", "-loglevel", "error", "-i", o, "-c:v", "libx264",
                   "-preset", a.preset, "-crf", str(a.crf), "-pix_fmt", "yuv420p"]
            if a.scale != 1.0:
                cmd += ["-vf", f"scale=trunc(iw*{a.scale}/2)*2:trunc(ih*{a.scale}/2)*2"]
            subprocess.run(cmd + [r], check=True)
            recoded.append(r)
        print(f"\nПерекодировано H.264 crf={a.crf} preset={a.preset} scale={a.scale}: "
              f"{sum(map(os.path.getsize, outs))} -> {sum(map(os.path.getsize, recoded))} байт "
              f"(видео: {len(recoded)})\n")

        video_dir = d_rc
        if a.inject_errors > 0:
            video_dir = os.path.join(tmp, "injected")
            os.makedirs(video_dir)
            frames_hit = cells = 0
            for r in recoded:
                fh, c = inject_errors(r, os.path.join(video_dir, os.path.basename(r)[:-4] + ".mkv"), a)
                frames_hit += fh
                cells += c
            print(f"Инъекция ошибок: испорчено ячеек: {cells} "
                  f"(кадров затронуто: {frames_hit}, по {a.inject_cells} ячеек в кадре)\n")
        stats = {}
        out = decode(video_dir, os.path.join(tmp, "restored"), stats_out=stats, password=a.password)
        if a.inject_errors > 0 and stats:
            print(f"\nИтог по RS: исправил {stats['rs_fixed']} пакетов "
                  f"({stats['rs_symbols']} символов), не справился с {stats['rs_fail']} "
                  "(счётчик включает и ошибки самого H.264)")
        ok = out is not None and sha256_file(out) == sha256_file(a.src)
        print("\nРЕЗУЛЬТАТ:", "PASS (sha256 совпал)" if ok else "FAIL")
        if a.keep:
            print("Файлы сохранены в", tmp)
        return 0 if ok else 1
    except subprocess.CalledProcessError:
        print("ffmpeg завершился с ошибкой", file=sys.stderr)
        return 1
    finally:
        if not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)


def decode_url(url, out_dir, password=None, cookies_browser=None):
    exe = shutil.which("yt-dlp")
    if exe:
        base = [exe]
    elif importlib.util.find_spec("yt_dlp"):
        base = [sys.executable, "-m", "yt_dlp"]
    else:
        print("yt-dlp не установлен. Установите: python -m pip install yt-dlp", file=sys.stderr)
        return 1
    extra = []
    if cookies_browser:
        try:
            help_text = subprocess.run(base + ["--help"], capture_output=True, encoding="utf-8",
                                       errors="replace", timeout=120).stdout
        except (OSError, subprocess.SubprocessError):
            help_text = ""
        if "--cookies-from-browser" not in help_text:
            print("ОШИБКА: эта версия yt-dlp не поддерживает --cookies-from-browser. "
                  "Обновите: python -m pip install -U yt-dlp", file=sys.stderr)
            return 1
        extra = ["--cookies-from-browser", cookies_browser]
    with tempfile.TemporaryDirectory(prefix="f2v_dl_") as tmp:
        fmt = "bestvideo[vcodec^=avc1]/bestvideo[ext=mp4]/bestvideo/best"
        try:
            subprocess.run(base + extra + ["-f", fmt, "-o", os.path.join(tmp, "video.%(ext)s"), url],
                           check=True)
        except subprocess.CalledProcessError:
            print("yt-dlp не смог скачать видео", file=sys.stderr)
            if cookies_browser:
                print(f"Если ошибка связана с cookies: закройте {cookies_browser}, обновите yt-dlp "
                      "(python -m pip install -U yt-dlp) или попробуйте другой браузер.", file=sys.stderr)
            return 1
        files = [f for f in os.listdir(tmp) if f.startswith("video.")]
        if not files:
            print("yt-dlp не создал файл", file=sys.stderr)
            return 1
        return 0 if decode(os.path.join(tmp, files[0]), out_dir, password=password) else 1


# ---------------------------------------------------------------- CLI

def add_encode_opts(p):
    p.add_argument("--block", type=int, default=8)
    p.add_argument("--width", type=int, default=1280)
    p.add_argument("--height", type=int, default=720)
    p.add_argument("--fps", type=int, default=30)
    p.add_argument("--ecc", type=int, default=32, help="RS-символов на пакет")
    p.add_argument("--redundancy", type=int, default=2, help="сколько раз повторять каждый пакет")
    p.add_argument("--packet-size", type=int, default=0, help="байт данных в пакете (0 = авто)")
    p.add_argument("--repeat", type=int, default=1,
                   help="сколько раз подряд показывать каждый кадр (защита от дропа кадров)")
    p.add_argument("--password", default=None, help="зашифровать AES-GCM этим паролем")
    p.add_argument("--split-size", type=parse_size, default=None, metavar="SIZE",
                   help="резать файл на части не больше SIZE (например 50M, 100K, 1G)")
    p.add_argument("--no-progress", action="store_true", help="не выводить строку прогресса")


def main():
    p = argparse.ArgumentParser(description="Файл <-> видео (устойчиво к перекодированию)")
    sub = p.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("encode")
    e.add_argument("src")
    e.add_argument("dst")
    add_encode_opts(e)

    d = sub.add_parser("decode")
    d.add_argument("src", help="видео или папка с видео (части одного файла)")
    d.add_argument("out_dir")
    d.add_argument("--block", type=int, default=None, help="не используется (сетка определяется сама)")
    d.add_argument("--password", default=None, help="пароль, если видео зашифровано")
    d.add_argument("--no-progress", action="store_true", help="не выводить строку прогресса")

    s = sub.add_parser("stress")
    s.add_argument("src")
    s.add_argument("--crf", type=int, default=23)
    s.add_argument("--preset", default="fast")
    s.add_argument("--scale", type=float, default=1.0)
    s.add_argument("--keep", action="store_true", help="не удалять временные видео")
    s.add_argument("--inject-errors", type=int, default=0, metavar="N",
                   help="испортить ячейки данных в N случайных кадрах (каждого видео) после H.264")
    s.add_argument("--inject-cells", type=int, default=8,
                   help="сколько ячеек инвертировать в каждом из N кадров (по умолчанию 8)")
    s.add_argument("--seed", type=int, default=None, help="seed для --inject-errors")
    add_encode_opts(s)

    u = sub.add_parser("decode-url")
    u.add_argument("url")
    u.add_argument("out_dir")
    u.add_argument("--password", default=None, help="пароль, если видео зашифровано")
    u.add_argument("--cookies-from-browser", choices=["chrome", "firefox", "edge"], default=None,
                   dest="cookies_browser", help="взять cookies из браузера (для приватных видео)")
    u.add_argument("--no-progress", action="store_true", help="не выводить строку прогресса")

    i = sub.add_parser("info", help="быстро показать, что внутри видео или папки с видео")
    i.add_argument("src", help="видео или папка с видео")

    a = p.parse_args()
    global PROGRESS
    PROGRESS = not getattr(a, "no_progress", False)
    if a.cmd == "info":
        return info(a.src)
    if a.cmd == "encode":
        encode(a.src, a.dst, a.block, a.width, a.height, a.fps, a.ecc, a.redundancy,
               a.packet_size, a.repeat, a.password, a.split_size)
        return 0
    if a.cmd == "decode":
        return 0 if decode(a.src, a.out_dir, a.block, password=a.password) else 1
    if a.cmd == "stress":
        return stress(a)
    return decode_url(a.url, a.out_dir, a.password, a.cookies_browser)


if __name__ == "__main__":
    sys.exit(main())
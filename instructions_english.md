# file2video instructions

## 1. Installation

Python 3.10+ is required.

| What | Command | When needed |
|---|---|---|
| Core libraries | `python -m pip install opencv-python numpy reedsolo` | always |
| Encryption | `python -m pip install cryptography` | with `--password` |
| YouTube download | `python -m pip install yt-dlp` | for `decode-url` |
| ffmpeg | [ffmpeg.org](https://ffmpeg.org/download.html), add to PATH (or `python -m pip install imageio-ffmpeg`) | for `stress` |

If `python` is not found, use the full path to `python.exe`.

## 2. Basic commands

```
python file2video.py encode input.bin video.mkv
python file2video.py decode video.mkv restored
```

- The file appears in `restored` under its original name.
- The file is written only if its sha256 matches. Otherwise the script prints which packets are missing and creates nothing.
- `.mkv` is lossless (large file), `.mp4` is lossy (smaller, lower quality). `.mkv` is the right choice for YouTube.

## 3. Flags

### `encode src dst`

| Flag | Default | What it does |
|---|---|---|
| `--block N` | 8 | cell size in pixels. Larger = more robust against heavy compression, but less data per frame (try 16) |
| `--width`, `--height` | 1280, 720 | frame size (adjusted to the grid, e.g. 1280x704 with `--block 16`) |
| `--fps N` | 30 | frame rate |
| `--ecc N` | 32 | Reed–Solomon bytes per packet; up to N/2 damaged bytes per packet are fixed (2–200) |
| `--redundancy N` | 2 | how many times every packet is repeated; the video grows proportionally |
| `--packet-size N` | auto | data bytes per packet, usually no need to change |
| `--repeat N` | 1 | show every frame N times in a row; protects against lost frames when the fps changes |
| `--password "string"` | none | encrypt with AES-GCM (key derived with scrypt) |
| `--split-size 50M` | none | split the file into parts (`100K`, `50M`, `1G`), giving `dst.part1.mkv`, `dst.part2.mkv`... |
| `--no-progress` | | hide the progress line |

### `decode src out_dir`

| Flag | What it does |
|---|---|
| `src` | a video **or a folder** of videos. A folder is scanned for all `.mkv`/`.mp4` files; parts are assembled using metadata, not file names |
| `--password "string"` | password, if the video is encrypted |
| `--block N` | unused (the grid is detected automatically), kept for compatibility |
| `--no-progress` | hide the progress line |

### `info video_or_folder`

Quickly (first frames only) shows name, size, encryption, part X of Y, ECC, redundancy and block size. For a folder it prints a table of all videos. Handy when a folder holds many parts.

> For videos made by older versions, name and size may show as `?`; a full `decode` recovers them.

### `stress src`

Robustness check without YouTube: encode → H.264 re-encoding via ffmpeg → decode → sha256 comparison. Prints `PASS` or `FAIL`. Accepts all `encode` flags plus:

| Flag | Default | What it does |
|---|---|---|
| `--crf N` | 23 | H.264 compression (higher = stronger; 23 is close to YouTube) |
| `--preset` | fast | x264 preset |
| `--scale X` | 1.0 | downscale after compression (`0.5` = half size) |
| `--inject-errors N` | 0 | corrupt cells in N random frames (of each video) to test Reed–Solomon |
| `--inject-cells K` | 8 | how many cells to corrupt in each frame |
| `--seed S` | random | seed for reproducibility |
| `--keep` | | keep the temporary videos |

### `decode-url url out_dir`

Downloads a video with yt-dlp and decodes it.

| Flag | What it does |
|---|---|
| `--password "string"` | password, if the video is encrypted |
| `--cookies-from-browser {chrome,firefox,edge}` | use browser cookies to download a private video |
| `--no-progress` | hide the progress line |

## 4. Scenarios

**Upload to YouTube and get the file back**

```
python file2video.py encode data.zip video.mkv
```
Upload `video.mkv`, wait for HD processing, then:
```
python file2video.py decode-url "https://youtu.be/..." restored
```

**Encrypted file**

```
python file2video.py encode secret.pdf v.mkv --password "my phrase"
python file2video.py decode v.mkv out --password "my phrase"
```
The password is not stored anywhere. If you forget it, the file cannot be recovered.

**Large file in parts**

```
python file2video.py encode big.bin out.mkv --split-size 100M
```
Upload all `out.partN.mkv` files. To restore, download them into one folder and decode the folder:
```
yt-dlp -f "bestvideo[vcodec^=avc1]/bestvideo" -o "parts/%(title)s.%(ext)s" URL1 URL2 URL3
python file2video.py decode parts restored
```
`decode-url` handles a single video, so use a folder for parts.

**Check whether a file will survive YouTube without uploading it**

```
python file2video.py stress data.zip --crf 30 --scale 0.5
python file2video.py stress data.zip --inject-errors 20 --inject-cells 40
```

## 5. If something does not match

The script's console messages are in Russian. The table shows the message as printed and what to do.

| Message (as printed) | Meaning / what to do |
|---|---|
| `видео зашифровано, укажите пароль` | the video is encrypted; add `--password` |
| `неверный пароль` | wrong password; check keyboard layout and case |
| `не хватает N пакетов (packet_id)` | N packets are missing; re-create the video with `--redundancy 3 --ecc 48` (add `--repeat 2` if the fps changes) or `--block 16`; make sure the HD version was downloaded |
| `не хватает частей [2] из 3` | part 2 of 3 is missing; put all parts into one folder |
| `это часть X из Y` | this is part X of Y; pass the folder with all parts, not a single video |
| `ни одного пакета не получено` | not a file2video video, or it is compressed too hard; try `--block 16` |
| `ffmpeg не найден` | ffmpeg not found; install it and add it to PATH |
| `Не удалось открыть VideoWriter` | VideoWriter failed to open; reinstall `opencv-python` (a build with FFmpeg is needed) |
| `yt-dlp не поддерживает --cookies-from-browser` | yt-dlp is too old; run `python -m pip install -U yt-dlp` |
| cookies error while downloading | close the browser, update yt-dlp or try another browser |

The defaults are enough for a normal YouTube upload. Raise `--ecc`, `--redundancy` and `--block` only if decode reports lost packets.

# file2video

Encodes any file into a video and back. The video survives YouTube re-encoding, so you can use YouTube as a "free disk".

> ⚠️ Use at your own risk: YouTube may delete a video or an account. Do not keep the only copy of important data there. Encrypt private files (`--password`).

## How it works

1. The file is read as raw bytes (any format works) and split into packets.
2. Each packet gets a checksum and Reed–Solomon error-correction codes that repair damaged bytes.
3. Packets are drawn as black-and-white blocks in video frames. Every packet is written several times in a different order.
4. When decoding, the script finds the grid in each frame by itself, fixes errors and rebuilds the file, verifying its sha256.

## Features

- Survives YouTube re-encoding (H.264/VP9), resolution changes, black bars and lost frames
- AES-GCM encryption with a password (`--password`)
- Large files can be split into parts (`--split-size`) and rebuilt from a folder
- Local stress test without YouTube (`stress`), including artificial errors
- Quick look inside a video (`info`)
- Download from YouTube and decode in one command (`decode-url`), including private videos
- Progress bar for encode and decode

## Installation

Python 3.10+ is required (tested on 3.12 and 3.14).

```
python -m pip install opencv-python numpy reedsolo
```

Optional:

```
python -m pip install cryptography   # for --password
python -m pip install yt-dlp         # for decode-url
```

The `stress` command needs [ffmpeg](https://ffmpeg.org/download.html) in PATH.

## Quick start

```
python file2video.py encode photo.png video.mkv      # file -> video
python file2video.py decode video.mkv restored       # video -> file in the "restored" folder
```

With encryption and splitting:

```
python file2video.py encode archive.zip out.mkv --password "phrase" --split-size 50M
python file2video.py decode folder_with_parts restored --password "phrase"
```

## Commands

| Command | What it does |
|---|---|
| `encode src dst` | file → video (`.mkv` lossless or `.mp4`) |
| `decode src out_dir` | video or folder of parts → file |
| `info video_or_folder` | quickly shows name, size, encryption, part number, ECC |
| `stress src` | robustness check: encode → H.264 → decode → sha256 comparison |
| `decode-url url out_dir` | downloads a video with yt-dlp and decodes it |

All flags and scenarios are described in [instructions_english.md](instructions_english.md).

## Limitations

- The video is much larger than the file: by default 1 MB of data ≈ 53 seconds of video. A 20 MB file ≈ 17 minutes of video (~174 MB on YouTube).
- YouTube may refuse very long videos (the limit depends on the account). Use `--split-size` for large files.
- After uploading, wait until YouTube finishes processing the video in HD.
- Videos made by older versions of the script can still be read.
- Console messages of the script are currently in Russian.

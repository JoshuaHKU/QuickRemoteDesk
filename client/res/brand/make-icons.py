#!/usr/bin/env python3
"""Regenerate every QRDesk icon asset from the scheme-A masters in this folder.

    python3 res/brand/make-icons.py        (run from client/, macOS only)

Masters (scheme A, primary colour #1A66E0):
  qrdesk-mac.svg   rounded plate, for the macOS app icon
  qrdesk-free.svg  free outline, for Windows / generic icons
  qrdesk-mono.svg  single colour (currentColor), for the tray / menu bar
SVGs are rasterised with AppKit (render.swift), so no extra tools are needed.
"""
import os, shutil, subprocess, sys, tempfile
from PIL import Image

HERE = os.path.dirname(os.path.abspath(__file__))
CLIENT = os.path.dirname(os.path.dirname(HERE))
TMP = tempfile.mkdtemp(prefix="qrd-icons-")
RENDER = os.path.join(TMP, "render")
subprocess.check_call(["swiftc", "-O", os.path.join(HERE, "render.swift"), "-o", RENDER])

def svg(name, color=None):
    src = os.path.join(HERE, name)
    if color is None:
        return src
    out = os.path.join(TMP, f"{color.strip('#')}-{name}")
    with open(src) as f, open(out, "w") as g:
        g.write(f.read().replace("currentColor", color))
    return out

def png(src, px, pad=0.0):
    out = os.path.join(TMP, f"{os.path.basename(src)}-{px}-{pad}.png")
    subprocess.check_call([RENDER, src, out, str(px), str(pad)])
    return Image.open(out).convert("RGBA")

def save(img, rel):
    path = os.path.join(CLIENT, rel)
    img.save(path)
    print("wrote", rel, img.size)

def ico(src, sizes, rel):
    imgs = [png(src, s) for s in sizes]
    path = os.path.join(CLIENT, rel)
    imgs[-1].save(path, format="ICO", sizes=[(s, s) for s in sizes], append_images=imgs[:-1])
    print("wrote", rel, sizes)

MAC, FREE, MONO = svg("qrdesk-mac.svg"), svg("qrdesk-free.svg"), svg("qrdesk-mono.svg", "#000000")
MAC_PAD = 100 / 1024  # Apple grid: 824 px plate on a 1024 px canvas

# macOS app icon
save(png(MAC, 1024, MAC_PAD), "res/mac-icon.png")
iconset = os.path.join(TMP, "AppIcon.iconset")
os.makedirs(iconset)
for pt in (16, 32, 128, 256, 512):
    for scale in (1, 2):
        px = pt * scale
        name = f"icon_{pt}x{pt}{'@2x' if scale == 2 else ''}.png"
        png(MAC, px, MAC_PAD).save(os.path.join(iconset, name))
subprocess.check_call(["iconutil", "-c", "icns", iconset, "-o",
                       os.path.join(CLIENT, "flutter/macos/Runner/AppIcon.icns")])
print("wrote flutter/macos/Runner/AppIcon.icns")

# macOS menu bar (template image: only the alpha channel matters)
save(png(MONO, 60), "res/mac-tray-dark-x2.png")
save(png(MONO, 48), "res/mac-tray-light-x2.png")

# generic PNGs (Cargo bundle icons, flutter_launcher_icons source, Linux)
save(png(FREE, 1024), "res/icon.png")
for px, rel in ((32, "res/32x32.png"), (64, "res/64x64.png"), (128, "res/128x128.png"),
                (256, "res/128x128@2x.png")):
    save(png(FREE, px), rel)

# Windows
ico(FREE, [16, 20, 24, 32, 48, 64, 256], "res/icon.ico")
ico(FREE, [16, 20, 24, 32, 48, 64, 256], "flutter/windows/runner/resources/app_icon.ico")
ico(FREE, [16, 20, 24, 32, 48], "res/tray-icon.ico")

# vector copies used by the app and the Linux packages
for rel in ("flutter/assets/icon.svg", "res/scalable.svg", "res/logo.svg"):
    shutil.copy(FREE, os.path.join(CLIENT, rel))
    print("wrote", rel)
shutil.rmtree(TMP)

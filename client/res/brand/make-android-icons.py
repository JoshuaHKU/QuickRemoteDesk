#!/usr/bin/env python3
"""Regenerate the Android launcher and notification icons from the scheme-A masters.
根据方案 A 的母版重新生成安卓的启动图标和通知图标。

    python3 res/brand/make-android-icons.py        (run from client/, macOS only)

  ic_launcher.png / ic_launcher_round.png   legacy icons (before Android 8), 48 dp
  ic_launcher_foreground.png                adaptive foreground, 108 dp canvas, art in the 66 dp safe zone
  ic_launcher_monochrome.png                themed icon (Android 13+), single colour
  ic_stat_logo.png                          notification icon, white on transparent, 24 dp
"""
import os, shutil, subprocess, sys, tempfile
from PIL import Image, ImageDraw

HERE = os.path.dirname(os.path.abspath(__file__))
CLIENT = os.path.dirname(os.path.dirname(HERE))
RES = os.path.join(CLIENT, "flutter/android/app/src/main/res")
TMP = tempfile.mkdtemp(prefix="qrd-android-icons-")
RENDER = os.path.join(TMP, "render")
subprocess.check_call(["swiftc", "-O", os.path.join(HERE, "render.swift"), "-o", RENDER])

DENSITIES = {"mdpi": 1.0, "hdpi": 1.5, "xhdpi": 2.0, "xxhdpi": 3.0, "xxxhdpi": 4.0}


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


def save(img, density, name):
    path = os.path.join(RES, f"mipmap-{density}", name)
    img.save(path)
    print("wrote", os.path.relpath(path, CLIENT), img.size)


def round_icon(px):
    # The free outline on a white disc, like the launcher's own round mask.
    # 白色圆底加无底板图形，与系统的圆形图标一致。
    disc = Image.new("RGBA", (px, px), (0, 0, 0, 0))
    ImageDraw.Draw(disc).ellipse((0, 0, px - 1, px - 1), fill=(255, 255, 255, 255))
    disc.alpha_composite(png(svg("qrdesk-free.svg"), px, 0.17))
    return disc


for d, k in DENSITIES.items():
    legacy = round(48 * k)
    save(png(svg("qrdesk-mac.svg"), legacy, 0.04), d, "ic_launcher.png")
    save(round_icon(legacy), d, "ic_launcher_round.png")
    canvas = round(108 * k)
    # 66 dp safe zone out of 108 dp: keep the art inside about 60 % of the canvas.
    # 108 dp 画布中 66 dp 是安全区：图形控制在画布的约 60 % 以内。
    save(png(svg("qrdesk-free.svg"), canvas, 0.21), d, "ic_launcher_foreground.png")
    save(png(svg("qrdesk-mono.svg", "#000000"), canvas, 0.24), d, "ic_launcher_monochrome.png")
    save(png(svg("qrdesk-mono.svg", "#FFFFFF"), round(24 * k), 0.04), d, "ic_stat_logo.png")

shutil.rmtree(TMP)

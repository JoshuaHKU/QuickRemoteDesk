#!/bin/bash
# Short test videos for the simulated device (`native/src/bin/testhost.rs`), not committed.
#   samples.sh <directory>
# Display 0 is red, 1920x1080; display 1 is blue, 1280x720; a white box moves over both. Sixty
# frames, of which only the first is a key frame.
set -euo pipefail
mkdir -p "$1"
cd "$1"
one() {
  local n=$1 pic="color=c=$2:s=$3:r=30:d=2[b];color=c=white:s=120x120:r=30:d=2[w];[b][w]overlay=x='200+mod(n*20,900)':y=300:shortest=1"
  enc() { ffmpeg -v error -y -filter_complex "$pic" -frames:v 60 -pix_fmt yuv420p "$@"; }
  local vpx=(-deadline realtime -cpu-used 8 -lag-in-frames 0 -g 999 -auto-alt-ref 0 -b:v 2M)
  enc -c:v libvpx-vp9 "${vpx[@]}" "$n.vp9.ivf"
  enc -c:v libvpx "${vpx[@]}" "$n.vp8.ivf"
  enc -c:v libsvtav1 -preset 10 -g 999 -svtav1-params pred-struct=1 "$n.av1.ivf"
  enc -c:v libx264 -preset ultrafast -x264-params keyint=999:bframes=0:aud=1:repeat-headers=1 -f h264 "$n.h264"
  enc -c:v libx265 -preset ultrafast -x265-params keyint=999:bframes=0:aud=1:repeat-headers=1:log-level=none -f hevc "$n.h265"
  # What the Mac client itself uses; its SPS is the one that needs the repair.
  if ffmpeg -v quiet -encoders | grep -q h264_videotoolbox; then
    enc -c:v h264_videotoolbox -realtime 1 -g 999 -bf 0 -b:v 3M -bsf:v h264_metadata=aud=insert -f h264 "$n.h264"
  fi
}
one 0 red 1920x1080 &
A=$!
one 1 blue 1280x720 &
wait $A
wait $!

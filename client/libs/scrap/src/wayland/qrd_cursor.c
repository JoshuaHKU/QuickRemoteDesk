// QRDesk (doc 36 A.19): reads the pointer's shape from the SPA_META_Cursor metadata of a Mutter
// screen cast stream. GStreamer's pipewiresrc does not hand the bitmap on, hence libpipewire.
// The picture of the stream is never looked at. See mutter_cursor.rs.
#include <pipewire/pipewire.h>
#include <spa/buffer/meta.h>
#include <spa/param/buffers.h>
#include <spa/param/video/format-utils.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#define META_SIZE(w, h) \
  (sizeof(struct spa_meta_cursor) + sizeof(struct spa_meta_bitmap) + (w) * (h) * 4)
#define MAX_SIDE 1024

// What a callback reports: a new shape in `pixels` (RGBA, or BGRA if `bgra`, rows of `stride` bytes);
// without `pixels`, `w` is one of these.
enum { POINTER_LEFT = 0, POINTER_EMPTY = 1, POINTER_MOVED = 2 };
typedef void (*qrd_cursor_cb)(void *ud, const uint8_t *pixels, uint32_t len, uint32_t w, uint32_t h,
                              int32_t stride, int32_t hotx, int32_t hoty, int bgra);

struct reader {
  struct pw_main_loop *loop;
  struct pw_stream *stream;
  const int *stop;
  qrd_cursor_cb cb;
  void *ud;
  int ended;
};

// The metadata comes from another process: every offset and size is checked against the buffer
// before use, and a shape that does not fit is dropped.
//
// 元数据来自另一个进程：偏移和尺寸都先与缓冲区核对再使用，放不下的形状直接丢弃。
static void read_cursor(struct reader *r, struct spa_buffer *buf) {
  struct spa_meta *meta = spa_buffer_find_meta(buf, SPA_META_Cursor);
  if (!meta || meta->size < sizeof(struct spa_meta_cursor)) return;
  struct spa_meta_cursor *c = meta->data;
  if (!spa_meta_cursor_is_valid(c)) {
    r->cb(r->ud, NULL, 0, POINTER_LEFT, 0, 0, 0, 0, 0);
    return;
  }
  if (c->bitmap_offset < sizeof(struct spa_meta_cursor)) {
    r->cb(r->ud, NULL, 0, POINTER_MOVED, 0, 0, 0, 0, 0);
    return;
  }
  if ((uint64_t)c->bitmap_offset + sizeof(struct spa_meta_bitmap) > meta->size) return;
  struct spa_meta_bitmap *m = SPA_PTROFF(c, c->bitmap_offset, struct spa_meta_bitmap);
  uint32_t w = m->size.width, h = m->size.height;
  if (!w || !h || !m->offset) {
    r->cb(r->ud, NULL, 0, POINTER_EMPTY, 0, 0, 0, 0, 0);
    return;
  }
  if (w > MAX_SIDE || h > MAX_SIDE || m->stride < (int32_t)(w * 4)) return;
  if (m->format != SPA_VIDEO_FORMAT_RGBA && m->format != SPA_VIDEO_FORMAT_BGRA) return;
  uint64_t len = (uint64_t)m->stride * h;
  if ((uint64_t)c->bitmap_offset + m->offset + len > meta->size) return;
  r->cb(r->ud, SPA_PTROFF(m, m->offset, uint8_t), (uint32_t)len, w, h, m->stride, c->hotspot.x,
        c->hotspot.y, m->format == SPA_VIDEO_FORMAT_BGRA);
}

static void on_process(void *ud) {
  struct reader *r = ud;
  struct pw_buffer *b;
  while ((b = pw_stream_dequeue_buffer(r->stream))) {
    read_cursor(r, b->buffer);
    pw_stream_queue_buffer(r->stream, b);
  }
}

static void on_param_changed(void *ud, uint32_t id, const struct spa_pod *param) {
  struct reader *r = ud;
  if (!param || id != SPA_PARAM_Format) return;
  uint8_t mem[1024];
  struct spa_pod_builder b = SPA_POD_BUILDER_INIT(mem, sizeof(mem));
  const struct spa_pod *params[2];
  // Mutter wants room for a 384x384 bitmap, or it sends no cursor metadata at all (L0 A.9).
  params[0] = spa_pod_builder_add_object(
      &b, SPA_TYPE_OBJECT_ParamMeta, SPA_PARAM_Meta, SPA_PARAM_META_type, SPA_POD_Id(SPA_META_Cursor),
      SPA_PARAM_META_size,
      SPA_POD_CHOICE_RANGE_Int(META_SIZE(384, 384), META_SIZE(1, 1), META_SIZE(MAX_SIDE, MAX_SIDE)));
  params[1] = spa_pod_builder_add_object(
      &b, SPA_TYPE_OBJECT_ParamBuffers, SPA_PARAM_Buffers, SPA_PARAM_BUFFERS_dataType,
      SPA_POD_CHOICE_FLAGS_Int((1 << SPA_DATA_MemPtr) | (1 << SPA_DATA_MemFd)));
  pw_stream_update_params(r->stream, params, 2);
}

static void on_state_changed(void *ud, enum pw_stream_state old, enum pw_stream_state state,
                             const char *error) {
  struct reader *r = ud;
  (void)old;
  (void)error;
  if (state == PW_STREAM_STATE_ERROR || state == PW_STREAM_STATE_UNCONNECTED) {
    r->ended = 1;
    pw_main_loop_quit(r->loop);
  }
}

static const struct pw_stream_events events = {
    PW_VERSION_STREAM_EVENTS,
    .state_changed = on_state_changed,
    .param_changed = on_param_changed,
    .process = on_process,
};

static void on_timer(void *ud, uint64_t expirations) {
  struct reader *r = ud;
  (void)expirations;
  if (__atomic_load_n(r->stop, __ATOMIC_RELAXED)) pw_main_loop_quit(r->loop);
}

// Reads the stream with PipeWire object.serial `serial` until `*stop` is set (0), the stream
// ends (1) or it cannot be set up (-1). Calls `cb` on this thread.
//
// 读取序号为 `serial` 的流，一直阻塞到 `*stop` 被置位（0）、流结束（1）或无法建立（-1）。`cb`
// 在本线程上调用；`stop` 在返回之前必须一直有效。
int qrd_cursor_run(uint64_t serial, uint32_t max_fps, const int *stop, qrd_cursor_cb cb, void *ud) {
  struct reader r = {.stop = stop, .cb = cb, .ud = ud};
  int ret = -1;
  pw_init(NULL, NULL);
  r.loop = pw_main_loop_new(NULL);
  if (!r.loop) return -1;
  char target[32];
  snprintf(target, sizeof(target), "%llu", (unsigned long long)serial);
  // dont-reconnect: when the monitor goes, end; do not get linked to some other video source.
  r.stream = pw_stream_new_simple(
      pw_main_loop_get_loop(r.loop), "qrdesk-cursor",
      pw_properties_new(PW_KEY_MEDIA_TYPE, "Video", PW_KEY_MEDIA_CATEGORY, "Capture",
                        PW_KEY_MEDIA_ROLE, "Screen", PW_KEY_TARGET_OBJECT, target,
                        PW_KEY_NODE_DONT_RECONNECT, "true", NULL),
      &events, &r);
  if (r.stream) {
    uint8_t mem[1024];
    struct spa_pod_builder b = SPA_POD_BUILDER_INIT(mem, sizeof(mem));
    const struct spa_pod *params[1];
    params[0] = spa_pod_builder_add_object(
        &b, SPA_TYPE_OBJECT_Format, SPA_PARAM_EnumFormat, SPA_FORMAT_mediaType,
        SPA_POD_Id(SPA_MEDIA_TYPE_video), SPA_FORMAT_mediaSubtype, SPA_POD_Id(SPA_MEDIA_SUBTYPE_raw),
        SPA_FORMAT_VIDEO_format,
        SPA_POD_CHOICE_ENUM_Id(3, SPA_VIDEO_FORMAT_BGRx, SPA_VIDEO_FORMAT_BGRx, SPA_VIDEO_FORMAT_BGRA),
        SPA_FORMAT_VIDEO_size,
        SPA_POD_CHOICE_RANGE_Rectangle(&SPA_RECTANGLE(1920, 1080), &SPA_RECTANGLE(1, 1),
                                       &SPA_RECTANGLE(16384, 16384)),
        SPA_FORMAT_VIDEO_framerate, SPA_POD_Fraction(&SPA_FRACTION(0, 1)),
        SPA_FORMAT_VIDEO_maxFramerate,
        SPA_POD_CHOICE_RANGE_Fraction(&SPA_FRACTION(max_fps, 1), &SPA_FRACTION(1, 1),
                                      &SPA_FRACTION(max_fps, 1)));
    struct pw_loop *l = pw_main_loop_get_loop(r.loop);
    struct spa_source *timer = pw_loop_add_timer(l, on_timer, &r);
    struct timespec every = {.tv_nsec = 100 * 1000 * 1000};
    if (timer && pw_stream_connect(r.stream, PW_DIRECTION_INPUT, PW_ID_ANY, PW_STREAM_FLAG_AUTOCONNECT,
                                   params, 1) >= 0) {
      pw_loop_update_timer(l, timer, &every, &every, false);
      pw_main_loop_run(r.loop);
      ret = r.ended ? 1 : 0;
    }
    if (timer) pw_loop_destroy_source(l, timer);
    pw_stream_destroy(r.stream);
  }
  pw_main_loop_destroy(r.loop);
  return ret;
}

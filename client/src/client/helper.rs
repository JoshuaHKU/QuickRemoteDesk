use hbb_common::{
    get_time,
    message_proto::{Message, VoiceCallRequest, VoiceCallResponse},
};
use scrap::CodecFormat;
use std::collections::HashMap;

#[derive(Debug, Default)]
pub struct QualityStatus {
    pub speed: Option<String>,
    pub fps: HashMap<usize, i32>,
    pub delay: Option<i32>,
    pub target_bitrate: Option<i32>,
    pub codec_format: Option<CodecFormat>,
    pub chroma: Option<String>,
    /// 1.9 b107: received frame size, e.g. "960x540" (see `qrd_frame_size`).
    pub frame_size: Option<String>,
    /// Slowest display's local decode time in ms, e.g. "3.2".
    pub decode_ms: Option<String>,
    /// Slowest display's encode time on the host in ms, e.g. "6.4".
    pub encode_ms: Option<String>,
    /// Latest host quality event, "seq|kind|reason|value".
    pub host_event: Option<String>,
    /// Picture sizes that the host's graphics card is the reason for, "WxH WxH".
    pub card_sizes: Option<String>,
    /// Time to first picture: connect click (or session start) to first decoded frame, in ms.
    pub ttff_ms: Option<u64>,
}

#[inline]
pub fn new_voice_call_request(is_connect: bool) -> Message {
    let mut req = VoiceCallRequest::new();
    req.is_connect = is_connect;
    req.req_timestamp = get_time();
    let mut msg = Message::new();
    msg.set_voice_call_request(req);
    msg
}

#[inline]
pub fn new_voice_call_response(request_timestamp: i64, accepted: bool) -> Message {
    let mut resp = VoiceCallResponse::new();
    resp.accepted = accepted;
    resp.req_timestamp = request_timestamp;
    resp.ack_timestamp = get_time();
    let mut msg = Message::new();
    msg.set_voice_call_response(resp);
    msg
}

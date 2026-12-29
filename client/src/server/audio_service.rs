// both soundio and cpal use wasapi on windows and coreaudio on mac, they do not support loopback.
// libpulseaudio support loopback because pulseaudio is a standalone audio service with some
// configuration, but need to install the library and start the service on OS, not a good choice.
// windows: https://docs.microsoft.com/en-us/windows/win32/coreaudio/loopback-recording
// mac: https://github.com/mattingalls/Soundflower
// https://docs.microsoft.com/en-us/windows/win32/api/audioclient/nn-audioclient-iaudioclient
// https://github.com/ExistentialAudio/BlackHole

// if pactl not work, please run
// sudo apt-get --purge --reinstall install pulseaudio
// https://askubuntu.com/questions/403416/how-to-listen-live-sounds-from-input-from-external-sound-card
// https://wiki.debian.org/audio-loopback
// https://github.com/krruzic/pulsectl

use super::*;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
use hbb_common::anyhow::anyhow;
use magnum_opus::{Application::*, Channels::*, Encoder};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};

pub const NAME: &'static str = "audio";
pub const AUDIO_DATA_SIZE_U8: usize = 960 * 4; // 10ms in 48000 stereo
static RESTARTING: AtomicBool = AtomicBool::new(false);

/// What a viewer of a Mac without sound is told. The text itself is the translation key, so
/// that a controller without the translation shows a sentence.
#[cfg(any(target_os = "macos", test))]
pub const NO_SOUND: &str = "The sound of the remote Mac cannot be sent. Check that QRDesk may record the screen and audio on that Mac.";

/// The same for the other hosts whose sound is watched, which is Windows.
/// 其他被看护声音的被控端（即 Windows）上给控制端的同类提示。
#[cfg(any(windows, test))]
pub const NO_SOUND_OUTPUT: &str = "The sound of the remote computer cannot be sent. Check the sound output device of that computer.";

lazy_static::lazy_static! {
    static ref VOICE_CALL_INPUT_DEVICE: Arc::<Mutex::<Option<String>>> = Default::default();
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn new() -> GenericService {
    let svc = EmptyExtraFieldService::new(NAME.to_owned(), true);
    GenericService::repeat::<cpal_impl::State, _, _>(&svc.clone(), 33, cpal_impl::run);
    svc.sp
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn new() -> GenericService {
    let svc = EmptyExtraFieldService::new(NAME.to_owned(), true);
    GenericService::run(&svc.clone(), pa_impl::run);
    svc.sp
}

#[inline]
pub fn get_voice_call_input_device() -> Option<String> {
    VOICE_CALL_INPUT_DEVICE.lock().unwrap().clone()
}

#[inline]
pub fn set_voice_call_input_device(device: Option<String>, set_if_present: bool) {
    if !set_if_present && VOICE_CALL_INPUT_DEVICE.lock().unwrap().is_some() {
        return;
    }

    if *VOICE_CALL_INPUT_DEVICE.lock().unwrap() == device {
        return;
    }
    *VOICE_CALL_INPUT_DEVICE.lock().unwrap() = device;
    restart();
}

#[inline]
fn get_audio_input() -> String {
    VOICE_CALL_INPUT_DEVICE
        .lock()
        .unwrap()
        .clone()
        .unwrap_or(Config::get_option("audio-input"))
}

pub fn restart() {
    log::info!("restart the audio service, freezing now...");
    if RESTARTING.load(Ordering::SeqCst) {
        return;
    }
    RESTARTING.store(true, Ordering::SeqCst);
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod pa_impl {
    use super::*;

    /// Reading the sample bytes back as `f32` needs a 4-byte aligned pointer.
    /// Returns an aligned copy only when `data` is not already aligned; `None`
    /// means the caller can reinterpret `data` where it is, with no copy.
    fn align_to_32_if_needed(data: &[u8]) -> Option<hbb_common::mem::AlignedU8Vec> {
        if (data.as_ptr() as usize & 3) == 0 {
            return None;
        }
        let mut buf = hbb_common::mem::aligned_u8_vec(data.len(), 4);
        buf.extend_from_slice(data);
        Some(buf)
    }

    #[tokio::main(flavor = "current_thread")]
    pub async fn run(sp: EmptyExtraFieldService) -> ResultType<()> {
        hbb_common::sleep(0.1).await; // one moment to wait for _pa ipc
        RESTARTING.store(false, Ordering::SeqCst);
        #[cfg(target_os = "linux")]
        let mut stream = crate::ipc::connect(1000, "_pa").await?;
        new_sound();
        let mut encoder = Encoder::new(crate::platform::PA_SAMPLE_RATE, Stereo, LowDelay)?;
        #[cfg(target_os = "linux")]
        allow_err!(
            stream
                .send(&crate::ipc::Data::Config((
                    "audio-input".to_owned(),
                    Some(super::get_audio_input())
                )))
                .await
        );
        #[cfg(target_os = "linux")]
        let zero_audio_frame: Vec<f32> = vec![0.; AUDIO_DATA_SIZE_U8 / 4];
        #[cfg(target_os = "android")]
        let mut android_data = vec![];
        while sp.ok() && !RESTARTING.load(Ordering::SeqCst) {
            sp.snapshot(|sps| {
                sps.send(create_format_msg(crate::platform::PA_SAMPLE_RATE, 2));
                Ok(())
            })?;

            #[cfg(target_os = "linux")]
            if let Ok(data) = stream.next_raw().await {
                if data.len() == 0 {
                    send_f32(&zero_audio_frame, &mut encoder, &sp);
                    continue;
                }

                if data.len() != AUDIO_DATA_SIZE_U8 {
                    continue;
                }

                let data: Vec<u8> = data.into();
                let aligned = align_to_32_if_needed(&data);
                let bytes = aligned.as_deref().unwrap_or(&data[..]);
                // SAFETY: `bytes` is 4-byte aligned (either checked above or freshly
                // allocated with align 4), and only whole f32s are read from it.
                let data = unsafe {
                    std::slice::from_raw_parts::<f32>(bytes.as_ptr() as _, bytes.len() / 4)
                };
                send_f32(data, &mut encoder, &sp);
            }

            #[cfg(target_os = "android")]
            if scrap::android::ffi::get_audio_raw(&mut android_data, &mut vec![]).is_some() {
                // Keep `android_data` as the reusable receive buffer: overwriting it with
                // an exact-capacity aligned buffer only made the next `get_audio_raw`
                // reallocate it, which dropped the alignment again.
                let aligned = align_to_32_if_needed(&android_data);
                let bytes = aligned.as_deref().unwrap_or(&android_data[..]);
                // SAFETY: `bytes` is 4-byte aligned (either checked above or freshly
                // allocated with align 4), and only whole f32s are read from it.
                let data = unsafe {
                    std::slice::from_raw_parts::<f32>(bytes.as_ptr() as _, bytes.len() / 4)
                };
                send_f32(data, &mut encoder, &sp);
            } else {
                hbb_common::sleep(0.1).await;
            }
        }
        Ok(())
    }
}

#[inline]
#[cfg(feature = "screencapturekit")]
pub fn is_screen_capture_kit_available() -> bool {
    cpal::available_hosts()
        .iter()
        .any(|host| *host == cpal::HostId::ScreenCaptureKit)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod cpal_impl {
    use self::service::{Reset, ServiceSwap};
    use super::*;
    use crate::qrd_sound::{Blocks, Signals};
    use cpal::{
        traits::{DeviceTrait, HostTrait, StreamTrait},
        BufferSize, Device, Host, InputCallbackInfo, StreamConfig, SupportedStreamConfig,
    };
    #[cfg(any(windows, target_os = "macos"))]
    use std::collections::HashSet;

    lazy_static::lazy_static! {
        static ref HOST: Host = cpal::default_host();
    }

    #[cfg(feature = "screencapturekit")]
    lazy_static::lazy_static! {
        static ref HOST_SCREEN_CAPTURE_KIT: Result<Host, cpal::HostUnavailable> = cpal::host_from_id(cpal::HostId::ScreenCaptureKit);
    }

    /// What is recording; it stops when dropped.
    enum Source {
        Device(#[allow(dead_code)] Box<dyn StreamTrait>),
        #[cfg(target_os = "macos")]
        System(scrap::sck::audio::SystemAudio),
    }

    #[derive(Default)]
    pub struct State {
        stream: Option<(Source, Arc<Message>)>,
        #[cfg(target_os = "macos")]
        system: crate::qrd_sound::Retry,
        #[cfg(windows)]
        system: win_system::Sound,
    }

    impl super::service::Reset for State {
        fn reset(&mut self) {
            self.stream.take();
            #[cfg(target_os = "macos")]
            {
                self.system = Default::default();
            }
            #[cfg(windows)]
            {
                self.system = Default::default();
            }
        }
    }

    impl State {
        /// The sound settings changed. The viewers are the same, and so is what they were told.
        /// 声音设置变了。控制端还是那些，已告诉过它们的也不重复。
        fn restarted(&mut self) {
            #[cfg(windows)]
            let told = std::mem::take(&mut self.system.told);
            self.reset();
            #[cfg(windows)]
            {
                self.system.told = told;
            }
        }
    }

    fn run_restart(sp: EmptyExtraFieldService, state: &mut State) -> ResultType<()> {
        // Before the settings are read: a change that comes in meanwhile starts the next round.
        // 在读取设置之前清除：期间又来的变化会开始下一轮。
        RESTARTING.store(false, Ordering::SeqCst);
        let done = start_anew(sp, state);
        if done.is_err() {
            // Try again, as nobody else would.
            // 再试一次，因为不会有别人来触发。
            RESTARTING.store(true, Ordering::SeqCst);
        }
        done
    }

    fn start_anew(sp: EmptyExtraFieldService, state: &mut State) -> ResultType<()> {
        #[cfg(target_os = "macos")]
        if wants_system_sound() {
            let system = state.system.restarted();
            state.reset();
            state.system = system;
            return mac_system::run(&sp, state);
        }
        state.restarted();
        #[cfg(windows)]
        if keeps_system_sound() {
            return win_system::run(&sp, state);
        }
        sp.snapshot(|_sps: ServiceSwap<_>| Ok(()))?;
        match &state.stream {
            None => {
                state.stream = Some(play(&sp, None)?);
            }
            _ => {}
        }
        if let Some((_, format)) = &state.stream {
            sp.send_shared(format.clone());
        }
        Ok(())
    }

    fn run_serv_snapshot(sp: EmptyExtraFieldService, state: &mut State) -> ResultType<()> {
        sp.snapshot(|sps| {
            match &state.stream {
                None => {
                    state.stream = Some(play(&sp, None)?);
                }
                _ => {}
            }
            if let Some((_, format)) = &state.stream {
                sps.send_shared(format.clone());
            }
            Ok(())
        })?;
        Ok(())
    }

    pub fn run(sp: EmptyExtraFieldService, state: &mut State) -> ResultType<()> {
        if !RESTARTING.load(Ordering::SeqCst) {
            #[cfg(target_os = "macos")]
            if wants_system_sound() {
                return mac_system::run(&sp, state);
            }
            #[cfg(windows)]
            if keeps_system_sound() {
                return win_system::run(&sp, state);
            }
            run_serv_snapshot(sp, state)
        } else {
            run_restart(sp, state)
        }
    }

    #[cfg(feature = "screencapturekit")]
    fn get_device() -> ResultType<(Device, SupportedStreamConfig)> {
        let audio_input = super::get_audio_input();
        if !audio_input.is_empty() {
            return get_audio_input(&audio_input);
        }
        if !is_screen_capture_kit_available() {
            return get_audio_input("");
        }
        let device = HOST_SCREEN_CAPTURE_KIT
            .as_ref()?
            .default_input_device()
            .with_context(|| "Failed to get default input device for loopback")?;
        let format = device
            .default_input_config()
            .map_err(|e| anyhow!(e))
            .with_context(|| "Failed to get input output format")?;
        log::info!("Default input format: {:?}", format);
        Ok((device, format))
    }

    #[cfg(windows)]
    fn get_device() -> ResultType<(Device, SupportedStreamConfig)> {
        let audio_input = super::get_audio_input();
        if !audio_input.is_empty() {
            return get_audio_input(&audio_input);
        }
        let device = HOST
            .default_output_device()
            .with_context(|| "Failed to get default output device for loopback")?;
        // Do not ask for its name: cpal panics if the device has just gone.
        // 不要取设备名：设备刚消失时 cpal 会 panic。
        log::info!("Default output device found");
        let format = device
            .default_output_config()
            .map_err(|e| anyhow!(e))
            .with_context(|| "Failed to get default output format")?;
        log::info!("Default output format: {:?}", format);
        Ok((device, format))
    }

    #[cfg(not(any(windows, feature = "screencapturekit")))]
    fn get_device() -> ResultType<(Device, SupportedStreamConfig)> {
        let audio_input = super::get_audio_input();
        get_audio_input(&audio_input)
    }

    fn get_audio_input(audio_input: &str) -> ResultType<(Device, SupportedStreamConfig)> {
        let mut device = None;
        #[cfg(feature = "screencapturekit")]
        if !audio_input.is_empty() && is_screen_capture_kit_available() {
            for d in HOST_SCREEN_CAPTURE_KIT
                .as_ref()?
                .devices()
                .with_context(|| "Failed to get audio devices")?
            {
                if d.name().unwrap_or("".to_owned()) == audio_input {
                    device = Some(d);
                    break;
                }
            }
        }
        if device.is_none() && !audio_input.is_empty() {
            for d in HOST
                .devices()
                .with_context(|| "Failed to get audio devices")?
            {
                if d.name().unwrap_or("".to_owned()) == audio_input {
                    device = Some(d);
                    break;
                }
            }
        }
        let device = device.unwrap_or(
            HOST.default_input_device()
                .with_context(|| "Failed to get default input device for loopback")?,
        );
        log::info!("Input device found, named: {}", device.name().is_ok());
        let format = device
            .default_input_config()
            .map_err(|e| anyhow!(e))
            .with_context(|| "Failed to get default input format")?;
        log::info!("Default input format: {:?}", format);
        Ok((device, format))
    }

    /// Whether to send what this Mac plays instead of a microphone: no device is chosen, and macOS
    /// can do it (design 63, item 5). Outside the host a voice call is the only listener, and a
    /// call without a microphone must not carry the caller's music unless they chose that.
    #[cfg(target_os = "macos")]
    fn wants_system_sound() -> bool {
        let call = VOICE_CALL_INPUT_DEVICE.lock().unwrap().is_some();
        system_sound_wanted(
            &super::get_audio_input(),
            call || crate::common::is_server_running(),
        ) && scrap::sck::audio::SystemAudio::supported()
    }

    #[cfg(target_os = "macos")]
    pub(super) fn system_sound_wanted(input: &str, chosen_or_host: bool) -> bool {
        input.is_empty() && chosen_or_host
    }

    /// The system's own sound on macOS.
    #[cfg(target_os = "macos")]
    mod mac_system {
        use super::*;
        use scrap::sck::{audio::SystemAudio, StopReason};
        use std::time::Instant;

        const RATE: u32 = 48000;
        const CHANNELS: u16 = 2;
        /// 10 ms, as from a device.
        const FRAME: usize = (RATE / 100) as usize * CHANNELS as usize;
        pub fn run(sp: &EmptyExtraFieldService, state: &mut State) -> ResultType<()> {
            let now = Instant::now();
            let ended = match &state.stream {
                Some((Source::System(s), _)) => match s.stop_reason() {
                    None => {
                        state.system.runs(now);
                        false
                    }
                    Some(StopReason::Undecided) => false,
                    Some(why) => {
                        log::warn!("the system ended the sound ({why:?})");
                        if why == StopReason::User {
                            let ended = crate::server::qrd_drop_ended(sp);
                            state.system.stopped_by_hand(if ended {
                                Default::default()
                            } else {
                                sp.subscriber_ids()
                            });
                        } else if state.system.ended(now) {
                            tell(sp, &mut state.system.told, NO_SOUND);
                        }
                        true
                    }
                },
                Some(_) => true,
                None => false,
            };
            if ended {
                state.stream = None;
            }
            state.system.listeners(&sp.subscriber_ids());
            let started = state.stream.is_none() && state.system.due(Instant::now());
            if started {
                match start(sp) {
                    Ok(s) => {
                        log::info!("sending the system sound");
                        state.stream = Some(s);
                        state.system.started(Instant::now());
                    }
                    // Never a microphone instead: nobody asked for one.
                    Err(e) => {
                        if state.system.failed(Instant::now()) {
                            log::error!("the system sound cannot be recorded: {e}");
                            tell(sp, &mut state.system.told, NO_SOUND);
                        } else {
                            log::warn!("the system sound did not start, trying again: {e}");
                        }
                    }
                }
            }
            let format = state.stream.as_ref().map(|(_, f)| f.clone());
            if let (true, Some(format)) = (started, &format) {
                sp.send_shared(format.clone());
            }
            // New viewers need the format; without a stream they get it when one starts.
            sp.snapshot(|sps| {
                if let Some(format) = &format {
                    sps.send_shared(format.clone());
                }
                Ok(())
            })
        }

        fn start(sp: &GenericService) -> ResultType<(Source, Arc<Message>)> {
            new_sound();
            let sp = sp.clone();
            let encoder = Mutex::new((
                Encoder::new(RATE, Stereo, LowDelay)?,
                Vec::<f32>::with_capacity(4 * FRAME),
            ));
            let audio = SystemAudio::new(RATE, CHANNELS, move |sound| {
                let mut lock = encoder.lock().unwrap();
                let (encoder, rest) = &mut *lock;
                rest.extend(sound);
                let whole = rest.len() / FRAME * FRAME;
                for frame in rest[..whole].chunks_exact(FRAME) {
                    send_f32(frame, encoder, &sp);
                }
                rest.drain(..whole);
            })
            .map_err(|e| anyhow!(e))?;
            Ok((
                Source::System(audio),
                Arc::new(create_format_msg(RATE, CHANNELS)),
            ))
        }

        #[cfg(test)]
        mod tests {
            use super::*;

            #[test]
            fn qrd_system_sound_only_where_nobody_chose_a_device() {
                assert!(system_sound_wanted("", true));
                assert!(!system_sound_wanted("USB Mic", true));
                // A call from a Mac without a microphone.
                assert!(!system_sound_wanted("", false));
            }

            #[test]
            fn qrd_each_viewer_is_told_once() {
                let sp = EmptyExtraFieldService::new("qrd_told".to_owned(), true).sp;
                let join = |id| {
                    let (tx, rx) = hbb_common::tokio::sync::mpsc::unbounded_channel();
                    sp.on_subscribe(ConnInner::new(id, Some(tx), None));
                    rx
                };
                let got = |rx: &mut hbb_common::tokio::sync::mpsc::UnboundedReceiver<_>| {
                    std::iter::from_fn(|| rx.try_recv().ok()).count()
                };
                let mut told = HashSet::new();
                let mut one = join(1);
                tell(&sp, &mut told, NO_SOUND_OUTPUT);
                tell(&sp, &mut told, NO_SOUND_OUTPUT);
                assert_eq!(got(&mut one), 1);
                let mut two = join(2);
                tell(&sp, &mut told, NO_SOUND_OUTPUT);
                assert_eq!((got(&mut one), got(&mut two)), (0, 1));
                // Who left and came back is told again.
                sp.on_unsubscribe(1);
                tell(&sp, &mut told, NO_SOUND_OUTPUT);
                let mut one = join(1);
                tell(&sp, &mut told, NO_SOUND_OUTPUT);
                assert_eq!((got(&mut one), got(&mut two)), (1, 0));
            }
        }
    }

    /// Whether this Windows host records what the computer plays, which is then kept going: no input
    /// is chosen, and it is no voice call. Calls from this computer record as they always did.
    ///
    /// 这台 Windows 被控端是否在录制电脑播放的声音并负责让它保持工作：没有指定声音输入，也不是
    /// 语音通话。从本机打出的语音通话仍按原来的方式录制。
    #[cfg(windows)]
    fn keeps_system_sound() -> bool {
        super::get_audio_input().is_empty() && crate::common::is_server_running()
    }

    /// What a Windows host plays, recorded from its default output (doc 99 §1).
    ///
    /// Windows 被控端播放的声音，从默认播放设备录制（文档 99 §1）。
    #[cfg(windows)]
    mod win_system {
        use super::*;
        use crate::{
            platform::windows::sound_output::Outputs,
            qrd_sound::{Recorder, Sent, System},
        };
        use std::time::Instant;

        struct Recording {
            signals: Arc<Signals>,
            since: Instant,
            heard: bool,
        }

        #[derive(Default)]
        pub struct Sound {
            recorder: Recorder,
            /// Belongs to `State::stream`.
            /// 与 `State::stream` 是同一次录制。
            recording: Option<Recording>,
            /// The format all viewers have. It outlives a recording, for who connects meanwhile.
            /// 所有控制端已有的声音格式。它比单次录制活得久，供期间接入的控制端使用。
            format: Sent<Arc<Message>>,
            /// Who knows that there is no sound.
            /// 已知道没有声音的控制端。
            pub told: HashSet<i32>,
            outputs: Outputs,
        }

        pub fn run(sp: &EmptyExtraFieldService, state: &mut State) -> ResultType<()> {
            let now = Instant::now();
            let s = &mut state.system;
            if state.stream.is_some() != s.recording.is_some() {
                // From another source.
                // 来自另一个来源。
                state.stream = None;
                s.recording = None;
            }
            let signals = s.recording.as_ref().map(|r| &*r.signals);
            let check = s.recorder.check(now, signals, &mut s.outputs);
            if check.stop.is_some() {
                // Ends the stream's thread, so nothing of the old sound comes after this.
                // 结束音频流的线程，此后不会再有旧录制的声音。
                state.stream = None;
                s.recording = None;
            }
            if let Some(r) = s.recording.as_mut().filter(|r| !r.heard) {
                if r.signals.heard() > 0 {
                    r.heard = true;
                    let after = now.saturating_duration_since(r.since).as_secs_f32();
                    log::info!("the first system sound was recorded after {after:.1} s");
                }
            }
            let mut silent = check.tell;
            if state.stream.is_none() && s.recorder.may_start(now) {
                if let Err(e) = start(sp, state) {
                    // Never a microphone instead: nobody asked for one.
                    log::warn!("the system sound did not start, trying again: {e}");
                    silent |= state.system.recorder.failed(Instant::now());
                }
            }
            if silent {
                tell(sp, &mut state.system.told, NO_SOUND_OUTPUT);
            }
            let format = state.system.format.get();
            sp.snapshot(|sps| {
                if let Some(format) = format {
                    sps.send_shared(format.clone());
                }
                Ok(())
            })
        }

        fn start(sp: &GenericService, state: &mut State) -> ResultType<()> {
            // Asked for before the stream: if the default changes in between, the next look sees
            // another device than this one and starts again.
            // 先查设备再建流：若默认设备在两者之间变了，下一次查询会看到另一个设备并重新开始。
            let Some(seen) = state.system.outputs.look()? else {
                bail!("no sound output");
            };
            let signals = Arc::new(Signals::default());
            let mask = seen.format.map_or(0, |f| f.mask);
            let (stream, format) = play(sp, Some((signals.clone(), mask)))?;
            log::info!("sending the system sound");
            let now = Instant::now();
            state.stream = Some((stream, format.clone()));
            state.system.recorder.started(now, seen);
            state.system.recording = Some(Recording {
                signals,
                since: now,
                heard: false,
            });
            if state.system.format.is_new(format.clone()) {
                sp.send_shared(format);
            }
            Ok(())
        }
    }

    /// Tells every viewer once that there is no sound.
    /// 告诉每个控制端一次：没有声音。
    #[cfg(any(windows, target_os = "macos"))]
    fn tell(sp: &GenericService, told: &mut HashSet<i32>, text: &str) {
        let n = sp.send_once_per_conn(no_sound_msg(text), told);
        if n > 0 {
            log::info!("told {n} viewer(s): {text}");
        }
    }

    #[cfg(any(windows, target_os = "macos"))]
    fn no_sound_msg(text: &str) -> Message {
        let mut mb = MessageBox::new();
        mb.msgtype = "custom-nocancel-nook-hasclose".to_owned();
        mb.title = "Audio Capture".to_owned();
        mb.text = text.to_owned();
        let mut msg = Message::new();
        msg.set_message_box(mb);
        msg
    }

    /// `watched` is given for the sound of the computer that `win_system` looks after, with the
    /// `MixFormat::mask` of the output.
    ///
    /// `watched`：录制由 `win_system` 看护的电脑声音时传入，附带播放设备的 `MixFormat::mask`。
    fn play(
        sp: &GenericService,
        watched: Option<(Arc<Signals>, u32)>,
    ) -> ResultType<(Source, Arc<Message>)> {
        use cpal::SampleFormat::*;
        let (device, config) = get_device()?;
        let sp = sp.clone();
        // Sample rate must be one of 8000, 12000, 16000, 24000, or 48000.
        let sample_rate_0 = config.sample_rate().0;
        let sample_rate = if sample_rate_0 < 12000 {
            8000
        } else if sample_rate_0 < 16000 {
            12000
        } else if sample_rate_0 < 24000 {
            16000
        } else if sample_rate_0 < 48000 {
            24000
        } else {
            48000
        };
        let ch = if config.channels() > 1 { Stereo } else { Mono };
        let stream = match config.sample_format() {
            I8 => build_input_stream::<i8>(device, &config, sp, sample_rate, ch, watched)?,
            I16 => build_input_stream::<i16>(device, &config, sp, sample_rate, ch, watched)?,
            I32 => build_input_stream::<i32>(device, &config, sp, sample_rate, ch, watched)?,
            I64 => build_input_stream::<i64>(device, &config, sp, sample_rate, ch, watched)?,
            U8 => build_input_stream::<u8>(device, &config, sp, sample_rate, ch, watched)?,
            U16 => build_input_stream::<u16>(device, &config, sp, sample_rate, ch, watched)?,
            U32 => build_input_stream::<u32>(device, &config, sp, sample_rate, ch, watched)?,
            U64 => build_input_stream::<u64>(device, &config, sp, sample_rate, ch, watched)?,
            F32 => build_input_stream::<f32>(device, &config, sp, sample_rate, ch, watched)?,
            F64 => build_input_stream::<f64>(device, &config, sp, sample_rate, ch, watched)?,
            f => bail!("unsupported audio format: {:?}", f),
        };
        stream.play()?;
        Ok((
            Source::Device(Box::new(stream)),
            Arc::new(create_format_msg(sample_rate, ch as _)),
        ))
    }

    fn build_input_stream<T>(
        device: cpal::Device,
        config: &cpal::SupportedStreamConfig,
        sp: GenericService,
        sample_rate: u32,
        encode_channel: magnum_opus::Channels,
        watched: Option<(Arc<Signals>, u32)>,
    ) -> ResultType<cpal::Stream>
    where
        T: cpal::SizedSample + dasp::sample::ToSample<f32>,
    {
        let (signals, system) = watched.unzip();
        let signals = signals.unwrap_or_default();
        let report = signals.clone();
        // On Windows a stream that reports an error has ended. Elsewhere nobody asks.
        // 在 Windows 上，报告了错误的流就已经结束了。其他平台没人查看。
        let err_fn = move |err: cpal::StreamError| report.failed(&err, true);
        let sample_rate_0 = config.sample_rate().0;
        log::debug!("Audio sample rate : {}", sample_rate);
        new_sound();
        let device_channel = config.channels();
        let mut encoder = Encoder::new(sample_rate, encode_channel, LowDelay)?;
        // https://www.opus-codec.org/docs/html_api/group__opusencoder.html#gace941e4ef26ed844879fde342ffbe546
        // https://chromium.googlesource.com/chromium/deps/opus/+/1.1.1/include/opus.h
        // Do not set `frame_size = sample_rate as usize / 100;`
        // Because we find `sample_rate as usize / 100` will cause encoder error in `encoder.encode_vec_float()` sometimes.
        // https://github.com/xiph/opus/blob/2554a89e02c7fc30a980b4f7e635ceae1ecba5d6/src/opus_encoder.c#L725
        // Of this stream alone, so that it never plays what another one left.
        // 只属于这个流，这样就不会把另一个流剩下的数据发出去。
        let mut blocks = Blocks::new(
            sample_rate_0,
            sample_rate,
            device_channel,
            encode_channel as _,
            system,
        );
        let timeout = None;
        let stream_config = StreamConfig {
            channels: device_channel,
            sample_rate: config.sample_rate(),
            buffer_size: BufferSize::Default,
        };
        let stream = device.build_input_stream(
            &stream_config,
            move |data: &[T], _: &InputCallbackInfo| {
                let buffer: Vec<f32> = data.iter().map(|s| T::to_sample(*s)).collect();
                signals.recorded(&buffer);
                blocks.push(buffer, |frame| send_f32(frame, &mut encoder, &sp));
            },
            err_fn,
            timeout,
        )?;
        Ok(stream)
    }
}

fn create_format_msg(sample_rate: u32, channels: u16) -> Message {
    let format = AudioFormat {
        sample_rate,
        channels: channels as _,
        ..Default::default()
    };
    let mut misc = Misc::new();
    misc.set_audio_format(format);
    let mut msg = Message::new();
    msg.set_misc(misc);
    msg
}

// use AUDIO_ZERO_COUNT for the Noise(Zero) Gate Attack Time
// every audio data length is set to 480
// MAX_AUDIO_ZERO_COUNT=800 is similar as Gate Attack Time 3~5s(Linux) || 6~8s(Windows)
const MAX_AUDIO_ZERO_COUNT: u16 = 800;
static AUDIO_ZERO_COUNT: AtomicU16 = AtomicU16::new(0);
static ENCODE_FAILED: AtomicBool = AtomicBool::new(false);

/// Another stream begins.
/// 开始了另一个音频流：清零静音计数与编码失败记录。
fn new_sound() {
    AUDIO_ZERO_COUNT.store(0, Ordering::Relaxed);
    ENCODE_FAILED.store(false, Ordering::Relaxed);
}

fn encode_failed(e: magnum_opus::Error, samples: usize) {
    if !ENCODE_FAILED.swap(true, Ordering::Relaxed) {
        log::error!("sound of {samples} samples cannot be encoded: {e}");
    }
}

fn send_f32(data: &[f32], encoder: &mut Encoder, sp: &GenericService) {
    if data.iter().filter(|x| **x != 0.).next().is_some() {
        AUDIO_ZERO_COUNT.store(0, Ordering::Relaxed);
    } else {
        let zeros = AUDIO_ZERO_COUNT.load(Ordering::Relaxed);
        if zeros > MAX_AUDIO_ZERO_COUNT {
            if zeros == MAX_AUDIO_ZERO_COUNT + 1 {
                log::debug!("Audio Zero Gate Attack");
                AUDIO_ZERO_COUNT.store(zeros + 1, Ordering::Relaxed);
            }
            return;
        }
        AUDIO_ZERO_COUNT.store(zeros + 1, Ordering::Relaxed);
    }
    #[cfg(target_os = "android")]
    {
        // the permitted opus data size are 120, 240, 480, 960, 1920, and 2880
        // if data size is bigger than BATCH_SIZE, AND is an integer multiple of BATCH_SIZE
        // then upload in batches
        const BATCH_SIZE: usize = 960;
        let input_size = data.len();
        if input_size > BATCH_SIZE && input_size % BATCH_SIZE == 0 {
            let n = input_size / BATCH_SIZE;
            for i in 0..n {
                match encoder
                    .encode_vec_float(&data[i * BATCH_SIZE..(i + 1) * BATCH_SIZE], BATCH_SIZE)
                {
                    Ok(data) => {
                        let mut msg_out = Message::new();
                        msg_out.set_audio_frame(AudioFrame {
                            data: data.into(),
                            ..Default::default()
                        });
                        sp.send(msg_out);
                    }
                    Err(e) => encode_failed(e, BATCH_SIZE),
                }
            }
        } else {
            log::debug!("invalid audio data size:{} ", input_size);
            return;
        }
    }

    #[cfg(not(target_os = "android"))]
    match encoder.encode_vec_float(data, data.len() * 6) {
        Ok(data) => {
            let mut msg_out = Message::new();
            msg_out.set_audio_frame(AudioFrame {
                data: data.into(),
                ..Default::default()
            });
            sp.send(msg_out);
        }
        Err(e) => encode_failed(e, data.len()),
    }
}

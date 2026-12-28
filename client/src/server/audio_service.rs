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
use std::sync::atomic::{AtomicBool, Ordering};

pub const NAME: &'static str = "audio";
pub const AUDIO_DATA_SIZE_U8: usize = 960 * 4; // 10ms in 48000 stereo
static RESTARTING: AtomicBool = AtomicBool::new(false);

/// What a viewer of a Mac without sound is told. The text itself is the translation key, so
/// that a controller without the translation shows a sentence.
#[cfg(any(target_os = "macos", test))]
pub const NO_SOUND: &str = "The sound of the remote Mac cannot be sent. Check that QRDesk may record the screen and audio on that Mac.";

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
        unsafe {
            AUDIO_ZERO_COUNT = 0;
        }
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
    use cpal::{
        traits::{DeviceTrait, HostTrait, StreamTrait},
        BufferSize, Device, Host, InputCallbackInfo, StreamConfig, SupportedStreamConfig,
    };

    lazy_static::lazy_static! {
        static ref HOST: Host = cpal::default_host();
        static ref INPUT_BUFFER: Arc<Mutex<std::collections::VecDeque<f32>>> = Default::default();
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
        system: mac_system::Retry,
    }

    impl super::service::Reset for State {
        fn reset(&mut self) {
            self.stream.take();
            #[cfg(target_os = "macos")]
            {
                self.system = Default::default();
            }
        }
    }

    fn run_restart(sp: EmptyExtraFieldService, state: &mut State) -> ResultType<()> {
        #[cfg(target_os = "macos")]
        if wants_system_sound() {
            // Leaves the flag to `mac_system::run`, which may have to try more than once.
            let system = state.system.restarted();
            state.reset();
            state.system = system;
            RESTARTING.store(false, Ordering::SeqCst);
            return mac_system::run(&sp, state);
        }
        state.reset();
        sp.snapshot(|_sps: ServiceSwap<_>| Ok(()))?;
        match &state.stream {
            None => {
                state.stream = Some(play(&sp)?);
            }
            _ => {}
        }
        if let Some((_, format)) = &state.stream {
            sp.send_shared(format.clone());
        }
        RESTARTING.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn run_serv_snapshot(sp: EmptyExtraFieldService, state: &mut State) -> ResultType<()> {
        sp.snapshot(|sps| {
            match &state.stream {
                None => {
                    state.stream = Some(play(&sp)?);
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
            run_serv_snapshot(sp, state)
        } else {
            run_restart(sp, state)
        }
    }

    fn send(
        data: Vec<f32>,
        sample_rate0: u32,
        sample_rate: u32,
        device_channel: u16,
        encode_channel: u16,
        encoder: &mut Encoder,
        sp: &GenericService,
    ) {
        let mut data = data;
        if sample_rate0 != sample_rate {
            data = crate::common::audio_resample(&data, sample_rate0, sample_rate, device_channel);
        }
        if device_channel != encode_channel {
            data = crate::common::audio_rechannel(
                data,
                sample_rate,
                sample_rate,
                device_channel,
                encode_channel,
            )
        }
        send_f32(&data, encoder, sp);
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
        // Not its name, which often has the name of a person in it.
        log::info!(
            "Default output device found, named: {}",
            device.name().is_ok()
        );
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
        use std::{
            collections::HashSet,
            time::{Duration, Instant},
        };

        const RATE: u32 = 48000;
        const CHANNELS: u16 = 2;
        /// 10 ms, as from a device.
        const FRAME: usize = (RATE / 100) as usize * CHANNELS as usize;
        /// The first tries come quickly, because around a display change the system refuses for a
        /// moment; then it is something the user has to fix.
        const QUICK: Duration = Duration::from_secs(2);
        const SLOW: Duration = Duration::from_secs(30);
        const QUICK_TRIES: u32 = 3;

        /// Sound that lasted this long worked; before that its end counts as a failure, or a
        /// system that lets it start and ends it at once would be asked 30 times a second.
        const WORKS: Duration = Duration::from_secs(5);

        /// When to try again, and which viewers know that there is no sound.
        #[derive(Default)]
        pub struct Retry {
            fails: u32,
            last: Option<Instant>,
            since: Option<Instant>,
            /// Who listened when somebody at the Mac stopped the sharing in a call from this Mac:
            /// nothing is closed, and the sound just stays off. (A host ends all connections and
            /// takes them off this service, see `qrd_drop_ended`.)
            leaving: HashSet<i32>,
            told: HashSet<i32>,
        }

        impl Retry {
            /// After the sound settings changed: try at once, but what was stopped by hand stays
            /// stopped, for a voice call changes them too.
            pub(super) fn restarted(&mut self) -> Self {
                if self.is_off() {
                    std::mem::take(self)
                } else {
                    Default::default()
                }
            }

            pub(super) fn started(&mut self, now: Instant) {
                self.since = Some(now);
            }

            /// It is still running.
            pub(super) fn runs(&mut self, now: Instant) {
                if self
                    .since
                    .map_or(false, |t| now.saturating_duration_since(t) >= WORKS)
                {
                    *self = Default::default();
                }
            }

            /// The system ended it. True once it is clear that it will not pass by itself.
            pub(super) fn ended(&mut self, now: Instant) -> bool {
                self.since = None;
                self.failed(now)
            }

            /// Somebody at the Mac stopped the sharing while `listeners` were there.
            pub(super) fn stopped_by_hand(&mut self, listeners: HashSet<i32>) {
                *self = Self {
                    leaving: listeners,
                    ..Default::default()
                };
            }

            /// Who listens now. Once all of those have gone, whoever is there came afterwards.
            pub(super) fn listeners(&mut self, now: &HashSet<i32>) {
                if self.leaving.is_disjoint(now) {
                    self.leaving.clear();
                }
            }

            pub(super) fn is_off(&self) -> bool {
                !self.leaving.is_empty()
            }

            pub(super) fn due(&self, now: Instant) -> bool {
                if self.is_off() {
                    return false;
                }
                let wait = if self.fails < QUICK_TRIES {
                    QUICK
                } else {
                    SLOW
                };
                self.last
                    .map_or(true, |t| now.saturating_duration_since(t) >= wait)
            }

            /// Count a failure. True once it is clear that it will not pass by itself.
            pub(super) fn failed(&mut self, now: Instant) -> bool {
                self.fails = self.fails.saturating_add(1);
                self.last = Some(now);
                self.fails >= QUICK_TRIES
            }
        }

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
                            tell(sp, state, NO_SOUND);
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
                            tell(sp, state, NO_SOUND);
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
            // SAFETY: as in `build_input_stream`; no other stream is running now.
            unsafe {
                AUDIO_ZERO_COUNT = 0;
            }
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

        fn tell(sp: &GenericService, state: &mut State, text: &str) {
            let n = sp.send_once_per_conn(no_sound_msg(text), &mut state.system.told);
            if n > 0 {
                log::info!("told {n} viewer(s): {text}");
            }
        }

        fn no_sound_msg(text: &str) -> Message {
            let mut mb = MessageBox::new();
            mb.msgtype = "custom-nocancel-nook-hasclose".to_owned();
            mb.title = "Audio Capture".to_owned();
            mb.text = text.to_owned();
            let mut msg = Message::new();
            msg.set_message_box(mb);
            msg
        }

        #[cfg(test)]
        mod tests {
            use super::*;

            #[test]
            fn qrd_sound_is_retried_quickly_then_slowly() {
                let t0 = Instant::now();
                let mut r = Retry::default();
                assert!(r.due(t0));
                assert!(!r.failed(t0));
                assert!(!r.due(t0 + Duration::from_secs(1)));
                assert!(r.due(t0 + QUICK));
                assert!(!r.failed(t0 + QUICK));
                assert!(r.failed(t0 + 2 * QUICK));
                assert!(!r.due(t0 + 3 * QUICK));
                assert!(r.due(t0 + 2 * QUICK + SLOW));
            }

            /// Rounds of `run`, 33 ms apart, against a system that ends every sound after `lasts`.
            fn starts_in_a_minute(lasts: Duration, by_hand: bool) -> u32 {
                let t0 = Instant::now();
                let mut r = Retry::default();
                let (mut starts, mut running) = (0, None);
                for ms in (0..60_000).step_by(33) {
                    let now = t0 + Duration::from_millis(ms);
                    if let Some(since) = running {
                        if now - since >= lasts {
                            if by_hand {
                                r.stopped_by_hand([1].into());
                            } else {
                                r.ended(now);
                            }
                            running = None;
                        } else {
                            r.runs(now);
                        }
                    }
                    if running.is_none() && r.due(now) {
                        r.started(now);
                        running = Some(now);
                        starts += 1;
                    }
                }
                starts
            }

            #[test]
            fn qrd_sound_that_ends_at_once_is_not_started_all_the_time() {
                let n = starts_in_a_minute(Duration::from_millis(10), false);
                assert!((3..=5).contains(&n), "{n}");
                // One end after a good while is made up for soon.
                let n = starts_in_a_minute(Duration::from_secs(40), false);
                assert_eq!(n, 2);
            }

            #[test]
            fn qrd_sound_stopped_by_hand_stays_off() {
                for lasts in [Duration::from_millis(10), Duration::from_secs(20)] {
                    assert_eq!(starts_in_a_minute(lasts, true), 1);
                }
                let mut r = Retry::default();
                r.stopped_by_hand([1].into());
                assert!(r.restarted().is_off());
                assert!(!Retry::default().restarted().is_off());
            }

            #[test]
            fn qrd_who_connects_after_a_stop_hears_the_sound() {
                let mut r = Retry::default();
                r.stopped_by_hand([1, 2].into());
                r.listeners(&[1, 2, 3].into());
                r.listeners(&[2, 3].into());
                assert!(r.is_off() && !r.due(Instant::now()));
                r.listeners(&[3].into());
                assert!(!r.is_off() && r.due(Instant::now()));
            }

            #[test]
            fn qrd_system_sound_only_where_nobody_chose_a_device() {
                assert!(system_sound_wanted("", true));
                assert!(!system_sound_wanted("USB Mic", true));
                // A call from a Mac without a microphone.
                assert!(!system_sound_wanted("", false));
            }
        }
    }

    fn play(sp: &GenericService) -> ResultType<(Source, Arc<Message>)> {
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
            I8 => build_input_stream::<i8>(device, &config, sp, sample_rate, ch)?,
            I16 => build_input_stream::<i16>(device, &config, sp, sample_rate, ch)?,
            I32 => build_input_stream::<i32>(device, &config, sp, sample_rate, ch)?,
            I64 => build_input_stream::<i64>(device, &config, sp, sample_rate, ch)?,
            U8 => build_input_stream::<u8>(device, &config, sp, sample_rate, ch)?,
            U16 => build_input_stream::<u16>(device, &config, sp, sample_rate, ch)?,
            U32 => build_input_stream::<u32>(device, &config, sp, sample_rate, ch)?,
            U64 => build_input_stream::<u64>(device, &config, sp, sample_rate, ch)?,
            F32 => build_input_stream::<f32>(device, &config, sp, sample_rate, ch)?,
            F64 => build_input_stream::<f64>(device, &config, sp, sample_rate, ch)?,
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
    ) -> ResultType<cpal::Stream>
    where
        T: cpal::SizedSample + dasp::sample::ToSample<f32>,
    {
        let err_fn = move |err| {
            // too many UnknownErrno, will improve later
            log::trace!("an error occurred on stream: {}", err);
        };
        let sample_rate_0 = config.sample_rate().0;
        log::debug!("Audio sample rate : {}", sample_rate);
        unsafe {
            AUDIO_ZERO_COUNT = 0;
        }
        let device_channel = config.channels();
        let mut encoder = Encoder::new(sample_rate, encode_channel, LowDelay)?;
        // https://www.opus-codec.org/docs/html_api/group__opusencoder.html#gace941e4ef26ed844879fde342ffbe546
        // https://chromium.googlesource.com/chromium/deps/opus/+/1.1.1/include/opus.h
        // Do not set `frame_size = sample_rate as usize / 100;`
        // Because we find `sample_rate as usize / 100` will cause encoder error in `encoder.encode_vec_float()` sometimes.
        // https://github.com/xiph/opus/blob/2554a89e02c7fc30a980b4f7e635ceae1ecba5d6/src/opus_encoder.c#L725
        let frame_size = sample_rate_0 as usize / 100; // 10 ms
        let encode_len = frame_size * encode_channel as usize;
        let rechannel_len = encode_len * device_channel as usize / encode_channel as usize;
        INPUT_BUFFER.lock().unwrap().clear();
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
                let mut lock = INPUT_BUFFER.lock().unwrap();
                lock.extend(buffer);
                while lock.len() >= rechannel_len {
                    let frame: Vec<f32> = lock.drain(0..rechannel_len).collect();
                    send(
                        frame,
                        sample_rate_0,
                        sample_rate,
                        device_channel,
                        encode_channel as _,
                        &mut encoder,
                        &sp,
                    );
                }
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
static mut AUDIO_ZERO_COUNT: u16 = 0;

fn send_f32(data: &[f32], encoder: &mut Encoder, sp: &GenericService) {
    if data.iter().filter(|x| **x != 0.).next().is_some() {
        unsafe {
            AUDIO_ZERO_COUNT = 0;
        }
    } else {
        unsafe {
            if AUDIO_ZERO_COUNT > MAX_AUDIO_ZERO_COUNT {
                if AUDIO_ZERO_COUNT == MAX_AUDIO_ZERO_COUNT + 1 {
                    log::debug!("Audio Zero Gate Attack");
                    AUDIO_ZERO_COUNT += 1;
                }
                return;
            }
            AUDIO_ZERO_COUNT += 1;
        }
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
                    Err(_) => {}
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
        Err(_) => {}
    }
}

//! The default sound output and its meter: what `audio_service` has to know about the device whose
//! sound it records (doc 99 §1). cpal opens the same device, but shows neither its id nor a meter.
//!
//! Used on one thread only. Every call is a short question to a system library in this process or
//! to the audio service, and device names are never read.
//!
//! 默认播放设备及其音量表：`audio_service` 需要知道的、关于所录制设备的信息（文档 99 §1）。cpal 打开
//! 的是同一个设备，但不提供它的标识和音量表。
//!
//! 只在一个线程上使用。每次调用都只是向本进程内的系统库或音频服务简短地询问，从不读取设备名。

use crate::qrd_sound::{MixFormat, Seen, System};
use hbb_common::ResultType;
use windows::Win32::{
    Foundation::ERROR_NOT_FOUND,
    Media::Audio::{
        eConsole, eRender,
        Endpoints::{IAudioEndpointVolume, IAudioMeterInformation},
        IAudioClient, IMMDevice, IMMDeviceEnumerator, MMDeviceEnumerator, WAVEFORMATEXTENSIBLE,
    },
    System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_ALL,
        COINIT_APARTMENTTHREADED,
    },
};

/// COM on this thread. The same kind of apartment as cpal asks for on the same thread.
/// 本线程上的 COM。用与 cpal 在同一线程上要求的相同的单元类型。
struct Com {
    entered: bool,
    /// Must be left on the thread that entered.
    /// 必须在进入的那个线程上退出。
    _here: std::marker::PhantomData<*const ()>,
}

impl Com {
    fn enter() -> Self {
        // SAFETY: no requirements; each success is matched by one `CoUninitialize` in `drop`.
        // A failure means that the thread is in the other kind of apartment, which does as well.
        let entered = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }.is_ok();
        Self {
            entered,
            _here: Default::default(),
        }
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        if self.entered {
            // SAFETY: matches the successful call in `enter`, on the same thread.
            unsafe { CoUninitialize() };
        }
    }
}

/// Asks Windows about the default output.
/// 向 Windows 询问默认播放设备。
#[derive(Default)]
pub struct Outputs {
    // All of these are released before COM is left.
    // 这些都在退出 COM 之前释放（字段按声明顺序释放）。
    meter: Option<IAudioMeterInformation>,
    volume: Option<IAudioEndpointVolume>,
    list: Option<IMMDeviceEnumerator>,
    com: Option<Com>,
}

impl Outputs {
    fn device(&mut self) -> ResultType<Option<IMMDevice>> {
        self.com.get_or_insert_with(Com::enter);
        let list = match &self.list {
            Some(list) => list.clone(),
            // SAFETY: COM is entered on this thread.
            None => unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) }?,
        };
        // SAFETY: a valid interface, used on its own thread.
        match unsafe { list.GetDefaultAudioEndpoint(eRender, eConsole) } {
            Ok(device) => {
                self.list = Some(list);
                Ok(Some(device))
            }
            Err(e) if e.code() == ERROR_NOT_FOUND.to_hresult() => {
                self.list = Some(list);
                Ok(None)
            }
            Err(e) => {
                // Ask with a new one next time: the audio service may have been started again.
                // 下次换一个新的来问：系统的音频服务可能已经重启。
                self.list = None;
                Err(e.into())
            }
        }
    }
}

impl System for Outputs {
    fn look(&mut self) -> ResultType<Option<Seen>> {
        self.meter = None;
        self.volume = None;
        let Some(device) = self.device()? else {
            return Ok(None);
        };
        // SAFETY: a valid interface, used on its own thread.
        unsafe {
            self.meter = device.Activate(CLSCTX_ALL, None).ok();
            self.volume = device.Activate(CLSCTX_ALL, None).ok();
        }
        Ok(Some(Seen {
            id: id_of(&device)?,
            format: mix_format(&device),
        }))
    }

    fn level(&mut self) -> (Option<f32>, bool) {
        // SAFETY: valid interfaces, used on their own thread.
        unsafe {
            let level = self.meter.as_ref().and_then(|m| m.GetPeakValue().ok());
            // Only asked for while there is sound.
            // 只在有声音时才查询。
            let muted = match (&self.volume, level) {
                (Some(v), Some(level)) if level > 0. => {
                    v.GetMute().map_or(false, |x| x.as_bool())
                        || v.GetMasterVolumeLevelScalar().map_or(false, |x| x <= 0.)
                }
                _ => false,
            };
            (level, muted)
        }
    }
}

/// `wFormatTag` of a `WAVEFORMATEXTENSIBLE`, and how much that adds to `WAVEFORMATEX`.
const EXTENSIBLE: u16 = 0xfffe;
const EXTRA: u16 = 22;

fn mix_format(device: &IMMDevice) -> Option<MixFormat> {
    // SAFETY: a valid interface, used on its own thread; no stream is opened. On success the format
    // is a valid structure that is ours to free, and its tag and size tell which one it is.
    unsafe {
        let client: IAudioClient = device.Activate(CLSCTX_ALL, None).ok()?;
        let p = client.GetMixFormat().ok()?;
        if p.is_null() {
            return None;
        }
        let format = MixFormat {
            rate: (*p).nSamplesPerSec,
            channels: (*p).nChannels,
            bits: (*p).wBitsPerSample,
            mask: if (*p).wFormatTag == EXTENSIBLE && (*p).cbSize >= EXTRA {
                (*(p as *const WAVEFORMATEXTENSIBLE)).dwChannelMask
            } else {
                0
            },
        };
        CoTaskMemFree(Some(p as *const _));
        Some(format)
    }
}

fn id_of(device: &IMMDevice) -> ResultType<String> {
    // SAFETY: on success Windows gives a string that ends with a zero and is ours to free.
    unsafe {
        let text = device.GetId()?;
        let id = text.to_string();
        CoTaskMemFree(Some(text.as_ptr() as *const _));
        Ok(id?)
    }
}

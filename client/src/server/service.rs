use super::*;
use std::{
    collections::HashSet,
    ops::{Deref, DerefMut},
    thread::{self, JoinHandle},
    time,
};

pub trait Service: Send + Sync {
    fn name(&self) -> String;
    fn on_subscribe(&self, sub: ConnInner);
    fn on_unsubscribe(&self, id: i32);
    fn is_subed(&self, id: i32) -> bool;
    fn join(&self);
    fn get_option(&self, opt: &str) -> Option<String>;
    fn set_option(&self, opt: &str, val: &str) -> Option<String>;
    fn ok(&self) -> bool;
}

pub trait Subscriber: Default + Send + Sync + 'static {
    fn id(&self) -> i32;
    fn send(&mut self, msg: Arc<Message>);
}

#[derive(Default)]
pub struct ServiceInner<T: Subscriber + From<ConnInner>> {
    name: String,
    handle: Option<JoinHandle<()>>,
    subscribes: HashMap<i32, T>,
    new_subscribes: HashMap<i32, T>,
    /// The number of each subscription. See `subscriptions`.
    numbers: HashMap<i32, u64>,
    active: bool,
    need_snapshot: bool,
    options: HashMap<String, String>,
}

pub trait Reset {
    fn reset(&mut self);
    fn init(&mut self) {}
}

pub struct ServiceTmpl<T: Subscriber + From<ConnInner>>(Arc<RwLock<ServiceInner<T>>>);
pub struct ServiceSwap<T: Subscriber + From<ConnInner>>(ServiceTmpl<T>);
pub type GenericService = ServiceTmpl<ConnInner>;
pub const HIBERNATE_TIMEOUT: u64 = 30;
pub const MAX_ERROR_TIMEOUT: u64 = 1_000;
/// QRD (Windows capture failures): after this many identical errors in a row, retry less often.
const REPEATED_ERROR_THRESHOLD: u32 = 5;
const MAX_REPEATED_ERROR_TIMEOUT: u64 = 4_000;

/// QRD (Windows capture failures): counts consecutive identical service errors.
#[derive(Default)]
struct RepeatedError {
    last: String,
    count: u32,
}

impl RepeatedError {
    /// Records an error; returns how many times in a row it has been seen.
    fn note(&mut self, err: &str) -> u32 {
        if self.last == err {
            self.count += 1;
        } else {
            self.last = err.to_owned();
            self.count = 1;
        }
        self.count
    }

    /// Log the 1st, 2nd, 5th, 10th, 20th, 50th, 100th, ... occurrence.
    fn should_log(n: u32) -> bool {
        let mut m = n;
        while m >= 10 && m % 10 == 0 {
            m /= 10;
        }
        matches!(m, 1 | 2 | 5)
    }

    fn clear(&mut self, name: &str) {
        if self.count > 1 {
            log::info!(
                "{} service recovered after {} errors in a row",
                name,
                self.count
            );
        }
        self.count = 0;
        self.last.clear();
    }
}
pub const SERVICE_OPTION_VALUE_TRUE: &str = "1";
pub const SERVICE_OPTION_VALUE_FALSE: &str = "0";

#[derive(Clone)]
pub struct EmptyExtraFieldService {
    pub sp: GenericService,
}

impl Deref for EmptyExtraFieldService {
    type Target = ServiceTmpl<ConnInner>;

    fn deref(&self) -> &Self::Target {
        &self.sp
    }
}

impl DerefMut for EmptyExtraFieldService {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.sp
    }
}

impl EmptyExtraFieldService {
    pub fn new(name: String, need_snapshot: bool) -> Self {
        Self {
            sp: GenericService::new(name, need_snapshot),
        }
    }
}

impl<T: Subscriber + From<ConnInner>> ServiceInner<T> {
    fn send_new_subscribes(&mut self, msg: Arc<Message>) {
        for s in self.new_subscribes.values_mut() {
            s.send(msg.clone());
        }
    }

    fn swap_new_subscribes(&mut self) {
        for (_, s) in self.new_subscribes.drain() {
            self.subscribes.insert(s.id(), s);
        }
        debug_assert!(self.new_subscribes.is_empty());
    }

    #[inline]
    fn has_subscribes(&self) -> bool {
        self.subscribes.len() > 0 || self.new_subscribes.len() > 0
    }
}

impl<T: Subscriber + From<ConnInner>> Service for ServiceTmpl<T> {
    #[inline]
    fn name(&self) -> String {
        self.0.read().unwrap().name.clone()
    }

    fn is_subed(&self, id: i32) -> bool {
        self.0.read().unwrap().subscribes.get(&id).is_some()
            || self.0.read().unwrap().new_subscribes.get(&id).is_some()
    }

    fn on_subscribe(&self, sub: ConnInner) {
        let mut lock = self.0.write().unwrap();
        if lock.subscribes.get(&sub.id()).is_some() {
            return;
        }
        static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let number = LAST.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        lock.numbers.insert(sub.id(), number);
        if lock.need_snapshot {
            lock.new_subscribes.insert(sub.id(), sub.into());
        } else {
            lock.subscribes.insert(sub.id(), sub.into());
        }
    }

    fn on_unsubscribe(&self, id: i32) {
        let mut lock = self.0.write().unwrap();
        lock.numbers.remove(&id);
        if let None = lock.subscribes.remove(&id) {
            lock.new_subscribes.remove(&id);
        }
    }

    fn join(&self) {
        self.0.write().unwrap().active = false;
        let handle = self.0.write().unwrap().handle.take();
        if let Some(handle) = handle {
            if let Err(e) = handle.join() {
                log::error!("Failed to join thread for service {}, {:?}", self.name(), e);
            }
        }
    }

    fn get_option(&self, opt: &str) -> Option<String> {
        self.0.read().unwrap().options.get(opt).cloned()
    }

    fn set_option(&self, opt: &str, val: &str) -> Option<String> {
        self.0
            .write()
            .unwrap()
            .options
            .insert(opt.to_string(), val.to_string())
    }

    #[inline]
    fn ok(&self) -> bool {
        let lock = self.0.read().unwrap();
        lock.active && lock.has_subscribes()
    }
}

impl<T: Subscriber + From<ConnInner>> Clone for ServiceTmpl<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T: Subscriber + From<ConnInner>> ServiceTmpl<T> {
    pub fn new(name: String, need_snapshot: bool) -> Self {
        Self(Arc::new(RwLock::new(ServiceInner::<T> {
            name,
            active: true,
            need_snapshot,
            ..Default::default()
        })))
    }

    #[inline]
    pub fn is_option_true(&self, opt: &str) -> bool {
        self.get_option(opt)
            .map_or(false, |v| v == SERVICE_OPTION_VALUE_TRUE)
    }

    #[inline]
    pub fn set_option_bool(&self, opt: &str, val: bool) {
        if val {
            self.set_option(opt, SERVICE_OPTION_VALUE_TRUE);
        } else {
            self.set_option(opt, SERVICE_OPTION_VALUE_FALSE);
        }
    }

    #[inline]
    pub fn has_subscribes(&self) -> bool {
        self.0.read().unwrap().has_subscribes()
    }

    /// Whether a subscriber is waiting for `snapshot`.
    #[inline]
    pub fn has_waiting(&self) -> bool {
        !self.0.read().unwrap().new_subscribes.is_empty()
    }

    /// The connections that subscribed, also those waiting for `snapshot`.
    pub fn subscriber_ids(&self) -> HashSet<i32> {
        let lock = self.0.read().unwrap();
        let ids = lock.subscribes.keys().chain(lock.new_subscribes.keys());
        ids.copied().collect()
    }

    /// The connections that subscribed, each with a number that no other subscription in this
    /// process has: a connection that left and came back is not the same subscriber any more.
    ///
    /// 订阅了的连接，各带一个本进程内不重复的编号：离开过又回来的连接，不再算原来那个订阅者。
    pub fn subscriptions(&self) -> HashSet<(i32, u64)> {
        let lock = self.0.read().unwrap();
        lock.numbers.iter().map(|(id, n)| (*id, *n)).collect()
    }

    pub fn snapshot<F>(&self, callback: F) -> ResultType<()>
    where
        F: FnMut(ServiceSwap<T>) -> ResultType<()>,
    {
        if self.0.read().unwrap().new_subscribes.len() > 0 {
            log::info!("Call snapshot of {} service", self.name());
            let mut callback = callback;
            callback(ServiceSwap::<T>(self.clone()))?;
        }
        Ok(())
    }

    #[inline]
    pub fn send(&self, msg: Message) {
        self.send_shared(Arc::new(msg));
    }

    pub fn send_to(&self, msg: Message, id: i32) {
        if let Some(s) = self.0.write().unwrap().subscribes.get_mut(&id) {
            s.send(Arc::new(msg));
        }
    }

    /// To those of `subscriptions` that are still there. Returns how many that are.
    pub fn send_to_those(&self, msg: Message, to: &HashSet<(i32, u64)>) -> usize {
        let msg = Arc::new(msg);
        let mut lock = self.0.write().unwrap();
        let lock = &mut *lock;
        let mut n = 0;
        for (id, s) in lock.subscribes.iter_mut() {
            if matches!(lock.numbers.get(id), Some(number) if to.contains(&(*id, *number))) {
                s.send(msg.clone());
                n += 1;
            }
        }
        n
    }

    pub fn send_to_others(&self, msg: Message, id: i32) {
        let msg = Arc::new(msg);
        let mut lock = self.0.write().unwrap();
        for (sid, s) in lock.subscribes.iter_mut() {
            if *sid != id {
                s.send(msg.clone());
            }
        }
    }

    pub fn send_shared(&self, msg: Arc<Message>) {
        let mut lock = self.0.write().unwrap();
        for s in lock.subscribes.values_mut() {
            s.send(msg.clone());
        }
    }

    pub fn send_video_frame(&self, msg: Message) -> HashSet<i32> {
        self.send_video_frame_shared(Arc::new(msg))
    }

    pub fn send_video_frame_shared(&self, msg: Arc<Message>) -> HashSet<i32> {
        let mut conn_ids = HashSet::new();
        let mut lock = self.0.write().unwrap();
        for s in lock.subscribes.values_mut() {
            s.send(msg.clone());
            conn_ids.insert(s.id());
        }
        conn_ids
    }

    pub fn send_without(&self, msg: Message, sub: i32) {
        let mut lock = self.0.write().unwrap();
        let msg = Arc::new(msg);
        for s in lock.subscribes.values_mut() {
            if sub != s.id() {
                s.send(msg.clone());
            }
        }
    }

    /// QRD (Windows capture failures): send `msg` to every subscriber, including ones still waiting
    /// for their first snapshot (a video service that never captures a frame
    /// never promotes them), that is not in `sent` yet; `sent` is updated and
    /// pruned of connections that are gone. Returns how many got it.
    pub fn send_once_per_conn(&self, msg: Message, sent: &mut HashSet<i32>) -> usize {
        let msg = Arc::new(msg);
        let mut lock = self.0.write().unwrap();
        let lock = &mut *lock;
        sent.retain(|id| lock.subscribes.contains_key(id) || lock.new_subscribes.contains_key(id));
        let mut n = 0;
        for s in lock
            .subscribes
            .values_mut()
            .chain(lock.new_subscribes.values_mut())
        {
            if sent.insert(s.id()) {
                s.send(msg.clone());
                n += 1;
            }
        }
        n
    }

    pub fn repeat<S, F, Svc>(svc: &Svc, interval_ms: u64, callback: F)
    where
        F: 'static + FnMut(Svc, &mut S) -> ResultType<()> + Send,
        S: 'static + Default + Reset,
        Svc: 'static + Clone + Send + DerefMut<Target = ServiceTmpl<T>>,
    {
        let interval = time::Duration::from_millis(interval_ms);
        let mut callback = callback;
        let sp = svc.clone();
        let thread = thread::spawn(move || {
            let mut state = S::default();
            let mut may_reset = false;
            while sp.active() {
                let now = time::Instant::now();
                if sp.has_subscribes() {
                    if !may_reset {
                        may_reset = true;
                        state.init();
                    }
                    if let Err(err) = callback(sp.clone(), &mut state) {
                        log::error!("Error of {} service: {}", sp.name(), err);
                        thread::sleep(time::Duration::from_millis(MAX_ERROR_TIMEOUT));
                        #[cfg(windows)]
                        crate::platform::windows::try_change_desktop();
                    }
                } else if may_reset {
                    state.reset();
                    may_reset = false;
                }
                let elapsed = now.elapsed();
                if elapsed < interval {
                    thread::sleep(interval - elapsed);
                }
            }
            log::info!("Service {} exit", sp.name());
        });
        svc.0.write().unwrap().handle = Some(thread);
    }

    pub fn run<F, Svc>(svc: &Svc, callback: F)
    where
        F: 'static + FnMut(Svc) -> ResultType<()> + Send,
        Svc: 'static + Clone + Send + DerefMut<Target = ServiceTmpl<T>>,
    {
        let sp = svc.clone();
        let mut callback = callback;
        let thread = thread::spawn(move || {
            let mut error_timeout = HIBERNATE_TIMEOUT;
            // QRD (Windows capture failures): the same error over and over (a Windows host that
            // cannot capture, ~1/s for a whole session) is logged once, then
            // as a count, and the retry interval keeps growing up to
            // MAX_REPEATED_ERROR_TIMEOUT instead of staying at 1 s.
            let mut repeated = RepeatedError::default();
            while sp.active() {
                if sp.has_subscribes() {
                    log::debug!("Enter {} service inner loop", sp.name());
                    let tm = time::Instant::now();
                    if let Err(err) = callback(sp.clone()) {
                        let n = repeated.note(&err.to_string());
                        if RepeatedError::should_log(n) {
                            if n == 1 {
                                log::error!("Error of {} service: {}", sp.name(), err);
                            } else {
                                log::error!(
                                    "Error of {} service ({} times in a row): {}",
                                    sp.name(),
                                    n,
                                    err
                                );
                            }
                        }
                        if tm.elapsed() > time::Duration::from_millis(MAX_ERROR_TIMEOUT) {
                            error_timeout = HIBERNATE_TIMEOUT;
                        } else {
                            error_timeout *= 2;
                        }
                        let cap = if n > REPEATED_ERROR_THRESHOLD {
                            MAX_REPEATED_ERROR_TIMEOUT
                        } else {
                            MAX_ERROR_TIMEOUT
                        };
                        if error_timeout > cap {
                            error_timeout = cap;
                        }
                        thread::sleep(time::Duration::from_millis(error_timeout));
                        #[cfg(windows)]
                        crate::platform::windows::try_change_desktop();
                    } else {
                        repeated.clear(&sp.name());
                        log::debug!("Exit {} service inner loop", sp.name());
                    }
                }
                thread::sleep(time::Duration::from_millis(HIBERNATE_TIMEOUT));
            }
            log::info!("Service {} exit", sp.name());
        });
        svc.0.write().unwrap().handle = Some(thread);
    }

    #[inline]
    pub fn active(&self) -> bool {
        self.0.read().unwrap().active
    }
}

impl<T: Subscriber + From<ConnInner>> ServiceSwap<T> {
    #[inline]
    pub fn send(&self, msg: Message) {
        self.send_shared(Arc::new(msg));
    }

    #[inline]
    pub fn send_shared(&self, msg: Arc<Message>) {
        (self.0).0.write().unwrap().send_new_subscribes(msg);
    }

    #[inline]
    pub fn has_subscribes(&self) -> bool {
        (self.0).0.read().unwrap().subscribes.len() > 0
    }
}

impl<T: Subscriber + From<ConnInner>> Drop for ServiceSwap<T> {
    fn drop(&mut self) {
        (self.0).0.write().unwrap().swap_new_subscribes();
    }
}

#[cfg(test)]
mod qrd_tests {
    use super::RepeatedError;

    #[test]
    fn repeated_errors_are_logged_on_a_decimal_ladder() {
        let logged: Vec<u32> = (1..=1000)
            .filter(|n| RepeatedError::should_log(*n))
            .collect();
        assert_eq!(logged, vec![1, 2, 5, 10, 20, 50, 100, 200, 500, 1000]);
        let mut r = RepeatedError::default();
        assert_eq!(r.note("a"), 1);
        assert_eq!(r.note("a"), 2);
        assert_eq!(r.note("b"), 1);
        r.clear("x");
        assert_eq!(r.note("b"), 1);
    }
}

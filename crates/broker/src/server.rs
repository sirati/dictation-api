//! Local IPC server, peer authentication, coalescing bounded queues, watchdog expiry loop,
//! graceful shutdown, and opt-in test control socket (RFC §3, §8, §9).

use crate::core::{BrokerPolicy, ConnId, Core, CoreAction, PeerIdentity};
use dictation_protocol::{
    constants::{PROTOCOL_MAJOR, PROTOCOL_MINOR, disconnected_codes},
    consumer::ConsumerEvent,
    provider::ProviderEvent,
    types::{DisconnectedEvent, Endpoint, Role, Transport},
    wire::{encode_error, encode_event, encode_ok, parse_raw_command, read_frame},
};
use std::{
    collections::{HashMap, VecDeque},
    fs,
    io::{self, BufReader, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// Bounded per-connection outbound queue capacity in frames (RFC §3.5).
const OUTBOUND_QUEUE_CAPACITY: usize = 128;

/// Hard upper bound on simultaneous raw (including un-hello'd) sockets per listener.
const MAX_RAW_SOCKETS: usize = 1024;

/// Maximum time graceful shutdown waits for writer threads to flush `disconnected(broker_shutdown)`.
const GRACEFUL_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, PartialEq, Eq)]
enum CoalesceKey {
    Visualization(String),
    LiveTranscript(String),
    ProviderContext(String),
    ProviderLiveTranscriptEdit(String),
}

struct OutboundFrame {
    bytes: Vec<u8>,
    coalesce: Option<CoalesceKey>,
}

struct QueueInner {
    entries: VecDeque<OutboundFrame>,
    close_after_drain: bool,
    abort_now: bool,
}

enum PopResult {
    Frame(Vec<u8>),
    DrainComplete,
    Abort,
}

/// Bounded per-connection outbound queue with coalescing and prior-context purging (RFC §3.5).
struct OutboundQueue {
    inner: Mutex<QueueInner>,
    cv: Condvar,
}

impl OutboundQueue {
    fn new() -> Self {
        Self {
            inner: Mutex::new(QueueInner {
                entries: VecDeque::with_capacity(32),
                close_after_drain: false,
                abort_now: false,
            }),
            cv: Condvar::new(),
        }
    }

    fn try_push(&self, frame: OutboundFrame) -> Result<(), ()> {
        let mut inner = self.inner.lock().unwrap();
        if inner.abort_now || inner.close_after_drain {
            return Err(());
        }
        if let Some(ref key) = frame.coalesce {
            inner
                .entries
                .retain(|existing| existing.coalesce.as_ref() != Some(key));
        }
        if inner.entries.len() >= OUTBOUND_QUEUE_CAPACITY {
            return Err(());
        }
        inner.entries.push_back(frame);
        self.cv.notify_one();
        Ok(())
    }

    fn purge_provider_session_updates(&self, session: &str) {
        let mut inner = self.inner.lock().unwrap();
        inner.entries.retain(|entry| {
            !matches!(
                &entry.coalesce,
                Some(CoalesceKey::ProviderContext(s) | CoalesceKey::ProviderLiveTranscriptEdit(s))
                    if s == session
            )
        });
    }

    fn close_graceful(&self, final_frame: Option<Vec<u8>>) {
        let mut inner = self.inner.lock().unwrap();
        if inner.abort_now || inner.close_after_drain {
            return;
        }
        if let Some(bytes) = final_frame {
            inner.entries.push_back(OutboundFrame {
                bytes,
                coalesce: None,
            });
        }
        inner.close_after_drain = true;
        self.cv.notify_one();
    }

    fn abort_immediate(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.entries.clear();
        inner.abort_now = true;
        self.cv.notify_one();
    }

    fn pop(&self) -> PopResult {
        let mut inner = self.inner.lock().unwrap();
        loop {
            if inner.abort_now {
                return PopResult::Abort;
            }
            if let Some(frame) = inner.entries.pop_front() {
                return PopResult::Frame(frame.bytes);
            }
            if inner.close_after_drain {
                return PopResult::DrainComplete;
            }
            inner = self.cv.wait(inner).unwrap();
        }
    }
}

/// Platform-neutral stream shutdown handle held in `State::writers`.
trait PeerShutdown: Send + Sync {
    fn shutdown_read(&self);
    fn shutdown_both(&self);
}

struct PeerHandle {
    queue: Arc<OutboundQueue>,
    shutdown: Arc<dyn PeerShutdown>,
}

/// Shared Broker state protected by one lock.
#[derive(Default)]
pub struct State {
    pub core: Core,
    writers: HashMap<ConnId, PeerHandle>,
}

impl State {
    pub fn flush(&mut self) {
        while !self.core.actions.is_empty() {
            let batch = self.core.drain_actions();
            for action in batch {
                self.apply_action(action);
            }
        }
    }

    fn apply_action(&mut self, action: CoreAction) {
        match action {
            CoreAction::ReplyOk { conn, id, ok } => {
                if let Ok(bytes) = encode_ok(id, &ok) {
                    self.enqueue(&conn, OutboundFrame { bytes, coalesce: None });
                }
            }
            CoreAction::ReplyError { conn, id, error } => {
                if let Ok(bytes) = encode_error(id, &error) {
                    self.enqueue(&conn, OutboundFrame { bytes, coalesce: None });
                }
            }
            CoreAction::ConsumerEvent { conn, event } => {
                let coalesce = match &event {
                    ConsumerEvent::Visualization { session, .. } => {
                        Some(CoalesceKey::Visualization(session.clone()))
                    }
                    ConsumerEvent::LiveTranscript { session, .. } => {
                        Some(CoalesceKey::LiveTranscript(session.clone()))
                    }
                    _ => None,
                };
                if let Ok(bytes) = encode_event(&event) {
                    self.enqueue(&conn, OutboundFrame { bytes, coalesce });
                }
            }
            CoreAction::ProviderEvent { conn, event } => {
                let coalesce = match &event {
                    ProviderEvent::Context { session, .. } => {
                        Some(CoalesceKey::ProviderContext(session.clone()))
                    }
                    ProviderEvent::LiveTranscriptEdit { session, .. } => {
                        Some(CoalesceKey::ProviderLiveTranscriptEdit(session.clone()))
                    }
                    _ => None,
                };
                if let Ok(bytes) = encode_event(&event) {
                    self.enqueue(&conn, OutboundFrame { bytes, coalesce });
                }
            }
            CoreAction::PurgeProviderContext { conn, session } => {
                if let Some(handle) = self.writers.get(&conn) {
                    handle.queue.purge_provider_session_updates(&session);
                }
            }
            CoreAction::CloseConnection { conn, reason } => {
                if let Some(handle) = self.writers.remove(&conn) {
                    let final_frame = reason.and_then(|d| {
                        encode_event(&ConsumerEvent::Disconnected {
                            code: d.code,
                            message: d.message,
                        })
                        .ok()
                    });
                    handle.queue.close_graceful(final_frame);
                    handle.shutdown.shutdown_read();
                }
            }
        }
    }

    fn enqueue(&mut self, conn: &str, frame: OutboundFrame) {
        let overflow = self
            .writers
            .get(conn)
            .is_some_and(|h| h.queue.try_push(frame).is_err());
        if overflow {
            // RFC §3.5: Bounded outbound queue overflow disconnects slow peer immediately.
            if let Some(handle) = self.writers.remove(conn) {
                handle.queue.abort_immediate();
                handle.shutdown.shutdown_both();
            }
            self.core.disconnect(conn, Instant::now());
        }
    }
}

/// Coordinates graceful shutdown across listeners, writer threads, expiry thread, and main loop.
pub struct ShutdownCoordinator {
    started: AtomicBool,
    exit_lock: Mutex<bool>,
    exit_cv: Condvar,
    active_writers: Mutex<usize>,
    active_writers_cv: Condvar,
    cleanup_paths: Mutex<Vec<PathBuf>>,
}

impl ShutdownCoordinator {
    fn new() -> Self {
        Self {
            started: AtomicBool::new(false),
            exit_lock: Mutex::new(false),
            exit_cv: Condvar::new(),
            active_writers: Mutex::new(0),
            active_writers_cv: Condvar::new(),
            cleanup_paths: Mutex::new(Vec::new()),
        }
    }

    fn register_cleanup(&self, path: PathBuf) {
        self.cleanup_paths.lock().unwrap().push(path);
    }

    fn is_requested(&self) -> bool {
        self.started.load(Ordering::Acquire)
    }

    fn writer_enter(&self) {
        let mut count = self.active_writers.lock().unwrap();
        *count += 1;
    }

    fn writer_exit(&self) {
        let mut count = self.active_writers.lock().unwrap();
        *count = count.saturating_sub(1);
        if *count == 0 {
            self.active_writers_cv.notify_all();
        }
    }

    /// Broadcast `disconnected(code: "broker_shutdown")` to all peers, wait for writers to flush
    /// and half-close, and clean up runtime socket and discovery files.
    fn perform_graceful_shutdown(
        &self,
        state: &Arc<Mutex<State>>,
        expiry_wake: &Arc<Condvar>,
    ) {
        if self.started.swap(true, Ordering::AcqRel) {
            return;
        }

        let shutdown_frame = encode_event(&ConsumerEvent::Disconnected {
            code: disconnected_codes::BROKER_SHUTDOWN.into(),
            message: Some("broker shutting down".into()),
        })
        .ok();

        let handles: Vec<PeerHandle> = {
            let mut s = state.lock().unwrap();
            s.writers.drain().map(|(_, h)| h).collect()
        };

        for handle in handles {
            handle.queue.close_graceful(shutdown_frame.clone());
            handle.shutdown.shutdown_read();
        }
        expiry_wake.notify_all();

        let deadline = Instant::now() + GRACEFUL_SHUTDOWN_DRAIN_TIMEOUT;
        let mut count = self.active_writers.lock().unwrap();
        while *count > 0 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let (guard, _) = self
                .active_writers_cv
                .wait_timeout(count, remaining)
                .unwrap();
            count = guard;
        }
        drop(count);

        let paths = std::mem::take(&mut *self.cleanup_paths.lock().unwrap());
        for path in paths {
            let _ = fs::remove_file(path);
        }
    }

    fn signal_exit(&self) {
        *self.exit_lock.lock().unwrap() = true;
        self.exit_cv.notify_all();
        #[cfg(target_os = "macos")]
        if let Some(run_loop) = objc2_core_foundation::CFRunLoop::main() {
            run_loop.stop();
        }
    }

    fn wait_for_exit(&self) {
        let mut done = self.exit_lock.lock().unwrap();
        while !*done {
            done = self.exit_cv.wait(done).unwrap();
        }
    }
}

/// Shared handles needed to attach new peers (including from the Linux D-Bus §3.3 FD bridge).
#[derive(Clone)]
pub struct ServerContext {
    pub state: Arc<Mutex<State>>,
    pub expiry_wake: Arc<Condvar>,
    pub shutdown: Arc<ShutdownCoordinator>,
}

trait PeerTransport: Read + Write + Send + 'static {
    fn try_clone_split(&self) -> io::Result<(Box<dyn Read + Send>, Box<dyn Write + Send>)>;
    fn shutdown_handle(&self) -> Arc<dyn PeerShutdown>;
    fn shutdown_write(&self);
    fn shutdown_both(&self);
}

#[cfg(unix)]
mod unix_ipc {
    use super::*;
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;

    struct UnixShutdown(UnixStream);

    impl PeerShutdown for UnixShutdown {
        fn shutdown_read(&self) {
            let _ = self.0.shutdown(Shutdown::Read);
        }

        fn shutdown_both(&self) {
            let _ = self.0.shutdown(Shutdown::Both);
        }
    }

    pub struct UnixPeer(pub UnixStream);

    impl Read for UnixPeer {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for UnixPeer {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }

    impl PeerTransport for UnixPeer {
        fn try_clone_split(&self) -> io::Result<(Box<dyn Read + Send>, Box<dyn Write + Send>)> {
            let r = self.0.try_clone()?;
            let w = self.0.try_clone()?;
            let _ = w.set_write_timeout(Some(Duration::from_secs(2)));
            Ok((Box::new(r), Box::new(w)))
        }

        fn shutdown_handle(&self) -> Arc<dyn PeerShutdown> {
            Arc::new(UnixShutdown(self.0.try_clone().expect("clone unix stream")))
        }

        fn shutdown_write(&self) {
            let _ = self.0.shutdown(Shutdown::Write);
        }

        fn shutdown_both(&self) {
            let _ = self.0.shutdown(Shutdown::Both);
        }
    }

    /// Verify same-user identity and extract kernel-verified PID before reading any bytes (RFC §3.1).
    pub fn authenticate_unix_peer(stream: &UnixStream) -> io::Result<PeerIdentity> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let mut cred = libc::ucred {
                pid: 0,
                uid: u32::MAX,
                gid: u32::MAX,
            };
            let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
                    &mut len,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            if cred.uid != unsafe { libc::geteuid() } {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "peer UID does not match broker UID",
                ));
            }
            let pid = u32::try_from(cred.pid).map_err(|_| {
                io::Error::new(io::ErrorKind::PermissionDenied, "invalid peer PID")
            })?;
            if pid == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "peer PID is zero",
                ));
            }
            let start_time = crate::focus::linux_process_start_time(pid);
            let app_instance = crate::focus::resolve_app_instance(pid);
            let executable_path = crate::focus::resolve_executable_path(pid);
            Ok(PeerIdentity {
                pid,
                start_time,
                app_instance,
                executable_path,
            })
        }

        #[cfg(target_os = "macos")]
        {
            use std::os::fd::AsRawFd;
            let fd = stream.as_raw_fd();
            let mut euid: libc::uid_t = u32::MAX;
            let mut egid: libc::gid_t = u32::MAX;
            if unsafe { libc::getpeereid(fd, &mut euid, &mut egid) } != 0 {
                return Err(io::Error::last_os_error());
            }
            if euid != unsafe { libc::geteuid() } {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "peer UID does not match broker UID",
                ));
            }
            let mut pid: libc::pid_t = 0;
            let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
            if unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_LOCAL,
                    libc::LOCAL_PEERPID,
                    (&mut pid as *mut libc::pid_t).cast::<libc::c_void>(),
                    &mut len,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            let pid = u32::try_from(pid).map_err(|_| {
                io::Error::new(io::ErrorKind::PermissionDenied, "invalid peer PID")
            })?;
            if pid == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "peer PID is zero",
                ));
            }
            let start_time = crate::focus::macos_process_start_time(pid);
            let app_instance = crate::focus::resolve_app_instance(pid);
            let executable_path = crate::focus::resolve_executable_path(pid);
            Ok(PeerIdentity {
                pid,
                start_time,
                app_instance,
                executable_path,
            })
        }

        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            use std::os::fd::AsRawFd;
            let fd = stream.as_raw_fd();
            let mut euid: libc::uid_t = u32::MAX;
            let mut egid: libc::gid_t = u32::MAX;
            if unsafe { libc::getpeereid(fd, &mut euid, &mut egid) } != 0 {
                return Err(io::Error::last_os_error());
            }
            if euid != unsafe { libc::geteuid() } {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "peer UID does not match broker UID",
                ));
            }
            Ok(PeerIdentity::from_pid(0))
        }
    }

    pub fn verify_same_uid(stream: &UnixStream) -> bool {
        authenticate_unix_peer(stream).is_ok()
    }
}

#[cfg(windows)]
mod windows_ipc {
    use super::*;
    use std::{ffi::c_void, os::windows::ffi::OsStrExt, ptr};
    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA,
            ERROR_OPERATION_ABORTED, ERROR_PIPE_CONNECTED, FILETIME, GetLastError, HANDLE,
            INVALID_HANDLE_VALUE, LocalFree,
        },
        Security::{
            Authorization::{ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
            GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
            TOKEN_USER, TokenUser,
        },
        Storage::FileSystem::{
            FILE_FLAG_OVERLAPPED, FlushFileBuffers, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
        },
        System::{
            IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
            Pipes::{
                ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe,
                GetNamedPipeClientProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
            },
            Threading::{
                CreateEventW, GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken,
                PROCESS_QUERY_LIMITED_INFORMATION,
            },
        },
    };

    struct EventGuard(HANDLE);

    impl EventGuard {
        fn new() -> io::Result<Self> {
            let h = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
            if h.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(h))
        }
    }

    impl Drop for EventGuard {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    pub struct SharedPipe {
        handle: HANDLE,
        read_closed: AtomicBool,
        write_closed: AtomicBool,
    }

    unsafe impl Send for SharedPipe {}
    unsafe impl Sync for SharedPipe {}

    impl Drop for SharedPipe {
        fn drop(&mut self) {
            unsafe {
                CancelIoEx(self.handle, ptr::null());
                DisconnectNamedPipe(self.handle);
                CloseHandle(self.handle);
            }
        }
    }

    struct WinShutdown(Arc<SharedPipe>);

    impl PeerShutdown for WinShutdown {
        fn shutdown_read(&self) {
            self.0.read_closed.store(true, Ordering::Release);
            unsafe {
                CancelIoEx(self.0.handle, ptr::null());
            }
        }

        fn shutdown_both(&self) {
            self.0.read_closed.store(true, Ordering::Release);
            self.0.write_closed.store(true, Ordering::Release);
            unsafe {
                CancelIoEx(self.0.handle, ptr::null());
                DisconnectNamedPipe(self.0.handle);
            }
        }
    }

    #[derive(Clone)]
    pub struct WinPipePeer(Arc<SharedPipe>);

    impl Read for WinPipePeer {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() || self.0.read_closed.load(Ordering::Acquire) {
                return Ok(0);
            }
            let event = EventGuard::new()?;
            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            overlapped.hEvent = event.0;
            let to_read = buf.len().min(u32::MAX as usize) as u32;
            let mut transferred: u32 = 0;

            let ok = unsafe {
                ReadFile(
                    self.0.handle,
                    buf.as_mut_ptr(),
                    to_read,
                    &mut transferred,
                    &mut overlapped,
                )
            };
            if ok != 0 {
                return Ok(transferred as usize);
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_PENDING {
                let done = unsafe {
                    GetOverlappedResult(self.0.handle, &overlapped, &mut transferred, 1)
                };
                if done != 0 {
                    return Ok(transferred as usize);
                }
                let err = unsafe { GetLastError() };
                if matches!(err, ERROR_BROKEN_PIPE | ERROR_OPERATION_ABORTED) {
                    return Ok(0);
                }
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            if matches!(err, ERROR_BROKEN_PIPE | ERROR_OPERATION_ABORTED) {
                return Ok(0);
            }
            Err(io::Error::from_raw_os_error(err as i32))
        }
    }

    impl Write for WinPipePeer {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            if self.0.write_closed.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed"));
            }
            let event = EventGuard::new()?;
            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            overlapped.hEvent = event.0;
            let to_write = buf.len().min(u32::MAX as usize) as u32;
            let mut transferred: u32 = 0;

            let ok = unsafe {
                WriteFile(
                    self.0.handle,
                    buf.as_ptr(),
                    to_write,
                    &mut transferred,
                    &mut overlapped,
                )
            };
            if ok != 0 {
                return Ok(transferred as usize);
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_PENDING {
                let done = unsafe {
                    GetOverlappedResult(self.0.handle, &overlapped, &mut transferred, 1)
                };
                if done != 0 {
                    return Ok(transferred as usize);
                }
                let err = unsafe { GetLastError() };
                if matches!(
                    err,
                    ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_OPERATION_ABORTED
                ) {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe broken"));
                }
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            if matches!(
                err,
                ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_OPERATION_ABORTED
            ) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe broken"));
            }
            Err(io::Error::from_raw_os_error(err as i32))
        }

        fn flush(&mut self) -> io::Result<()> {
            unsafe {
                let _ = FlushFileBuffers(self.0.handle);
            }
            Ok(())
        }
    }

    impl PeerTransport for WinPipePeer {
        fn try_clone_split(&self) -> io::Result<(Box<dyn Read + Send>, Box<dyn Write + Send>)> {
            Ok((Box::new(self.clone()), Box::new(self.clone())))
        }

        fn shutdown_handle(&self) -> Arc<dyn PeerShutdown> {
            Arc::new(WinShutdown(Arc::clone(&self.0)))
        }

        fn shutdown_write(&self) {
            self.0.write_closed.store(true, Ordering::Release);
            unsafe {
                let _ = FlushFileBuffers(self.0.handle);
                DisconnectNamedPipe(self.0.handle);
            }
        }

        fn shutdown_both(&self) {
            self.0.read_closed.store(true, Ordering::Release);
            self.0.write_closed.store(true, Ordering::Release);
            unsafe {
                CancelIoEx(self.0.handle, ptr::null());
                DisconnectNamedPipe(self.0.handle);
            }
        }
    }

    pub fn current_user_sid() -> io::Result<String> {
        let mut token: HANDLE = ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed);
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut needed,
            )
        };
        unsafe {
            CloseHandle(token);
        }
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
        let mut sid_ptr: *mut u16 = ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_ptr) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut len = 0usize;
        unsafe {
            while *sid_ptr.add(len) != 0 {
                len += 1;
            }
        }
        let slice = unsafe { std::slice::from_raw_parts(sid_ptr, len) };
        let sid = String::from_utf16_lossy(slice);
        unsafe {
            LocalFree(sid_ptr.cast::<c_void>());
        }
        Ok(sid)
    }

    fn create_secured_pipe(pipe_name: &str, sddl: &str) -> io::Result<HANDLE> {
        let wide_name: Vec<u16> = std::ffi::OsStr::new(pipe_name)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let wide_sddl: Vec<u16> = std::ffi::OsStr::new(sddl)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let handle = unsafe {
            CreateNamedPipeW(
                wide_name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                &mut sa,
            )
        };
        unsafe {
            LocalFree(sd);
        }
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(handle)
    }

    fn windows_process_start_time(pid: u32) -> Option<u64> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return None;
        }
        let mut creation: FILETIME = unsafe { std::mem::zeroed() };
        let mut exit: FILETIME = unsafe { std::mem::zeroed() };
        let mut kernel: FILETIME = unsafe { std::mem::zeroed() };
        let mut user: FILETIME = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user)
        };
        unsafe {
            CloseHandle(handle);
        }
        if ok != 0 {
            Some(((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64))
        } else {
            None
        }
    }

    pub fn accept_loop(pipe_name: String, sid: String, role: Role, ctx: ServerContext) {
        let sddl = format!("D:(A;;GA;;;{sid})");
        while !ctx.shutdown.is_requested() {
            let Ok(handle) = create_secured_pipe(&pipe_name, &sddl) else {
                thread::sleep(Duration::from_millis(50));
                continue;
            };
            let Ok(event) = EventGuard::new() else {
                unsafe {
                    CloseHandle(handle);
                }
                continue;
            };
            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            overlapped.hEvent = event.0;
            let connected = unsafe { ConnectNamedPipe(handle, &mut overlapped) };
            let ok = if connected != 0 {
                true
            } else {
                let err = unsafe { GetLastError() };
                if err == ERROR_PIPE_CONNECTED {
                    true
                } else if err == ERROR_IO_PENDING {
                    let mut dummy: u32 = 0;
                    unsafe { GetOverlappedResult(handle, &overlapped, &mut dummy, 1) != 0 }
                } else {
                    false
                }
            };
            if !ok || ctx.shutdown.is_requested() {
                unsafe {
                    CloseHandle(handle);
                }
                continue;
            }
            let mut pid: u32 = 0;
            if unsafe { GetNamedPipeClientProcessId(handle, &mut pid) } == 0 || pid == 0 {
                unsafe {
                    DisconnectNamedPipe(handle);
                    CloseHandle(handle);
                }
                continue;
            }
            let identity = PeerIdentity {
                pid,
                start_time: windows_process_start_time(pid),
                app_instance: crate::focus::resolve_app_instance(pid),
                executable_path: crate::focus::resolve_executable_path(pid),
            };
            let peer = WinPipePeer(Arc::new(SharedPipe {
                handle,
                read_closed: AtomicBool::new(false),
                write_closed: AtomicBool::new(false),
            }));
            let peer_ctx = ctx.clone();
            thread::spawn(move || {
                run_peer(peer, role, identity, peer_ctx);
            });
        }
    }
}

/// Attach a pre-authenticated Unix stream (such as the Broker end of a D-Bus §3.3 `UnixStream::pair`)
/// directly to the Broker without calling `SO_PEERCRED` on the socket pair.
#[cfg(unix)]
pub fn attach_unix_peer(
    stream: std::os::unix::net::UnixStream,
    role: Role,
    identity: PeerIdentity,
    ctx: ServerContext,
) {
    thread::spawn(move || {
        run_peer(unix_ipc::UnixPeer(stream), role, identity, ctx);
    });
}

fn run_peer<T: PeerTransport>(
    transport: T,
    role: Role,
    identity: PeerIdentity,
    ctx: ServerContext,
) {
    if ctx.shutdown.is_requested() {
        transport.shutdown_both();
        return;
    }

    let Ok((reader_stream, mut writer_stream)) = transport.try_clone_split() else {
        transport.shutdown_both();
        return;
    };

    let conn_id = uuid::Uuid::new_v4().to_string();
    let queue = Arc::new(OutboundQueue::new());
    let shutdown_handle = transport.shutdown_handle();

    {
        let mut s = ctx.state.lock().unwrap();
        if s.writers.len() >= MAX_RAW_SOCKETS {
            transport.shutdown_both();
            return;
        }
        let before = s.core.next_deadline();
        s.writers.insert(
            conn_id.clone(),
            PeerHandle {
                queue: Arc::clone(&queue),
                shutdown: Arc::clone(&shutdown_handle),
            },
        );
        s.core.connect(conn_id.clone(), role, identity, Instant::now());
        if s.core.next_deadline() != before {
            ctx.expiry_wake.notify_one();
        }
    }

    // Spawn dedicated writer thread for this peer.
    let writer_queue = Arc::clone(&queue);
    let writer_shutdown = Arc::clone(&ctx.shutdown);
    ctx.shutdown.writer_enter();
    thread::spawn(move || {
        loop {
            match writer_queue.pop() {
                PopResult::Frame(bytes) => {
                    if writer_stream.write_all(&bytes).is_err() || writer_stream.flush().is_err() {
                        transport.shutdown_both();
                        break;
                    }
                }
                PopResult::DrainComplete => {
                    let _ = writer_stream.flush();
                    transport.shutdown_write();
                    break;
                }
                PopResult::Abort => {
                    transport.shutdown_both();
                    break;
                }
            }
        }
        writer_shutdown.writer_exit();
    });

    // Reader loop enforcing strict RFC §3.5 NDJSON framing and I-JSON rules.
    let mut reader = BufReader::new(reader_stream);
    let mut protocol_error_msg: Option<String> = None;

    loop {
        if ctx.shutdown.is_requested() {
            break;
        }
        let frame_bytes = match read_frame(&mut reader) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => break,
            Err(err) => {
                protocol_error_msg = Some(err.to_string());
                break;
            }
        };

        let raw_cmd = match parse_raw_command(&frame_bytes) {
            Ok(cmd) => cmd,
            Err(err) => {
                protocol_error_msg = Some(err.to_string());
                break;
            }
        };

        let mut s = ctx.state.lock().unwrap();
        if !s.writers.contains_key(&conn_id) {
            break;
        }
        let before = s.core.next_deadline();
        s.core.handle_raw_command(&conn_id, raw_cmd, Instant::now());
        s.flush();
        let still_open = s.writers.contains_key(&conn_id);
        if s.core.next_deadline() != before {
            ctx.expiry_wake.notify_one();
        }
        if !still_open {
            break;
        }
    }

    // Cleanup on peer EOF, framing/envelope error, or graceful close.
    let mut s = ctx.state.lock().unwrap();
    let before = s.core.next_deadline();
    if let Some(handle) = s.writers.remove(&conn_id) {
        let final_frame = protocol_error_msg.and_then(|msg| {
            let mut diag = msg;
            if diag.len() > 200 {
                let mut cut = 200;
                while cut > 0 && !diag.is_char_boundary(cut) {
                    cut -= 1;
                }
                diag.truncate(cut);
            }
            encode_event(&ConsumerEvent::Disconnected {
                code: disconnected_codes::PROTOCOL_ERROR.into(),
                message: Some(diag),
            })
            .ok()
        });
        handle.queue.close_graceful(final_frame);
    }
    s.core.disconnect(&conn_id, Instant::now());
    s.flush();
    if s.core.next_deadline() != before {
        ctx.expiry_wake.notify_one();
    }
}

#[cfg(unix)]
fn unix_accept_loop(
    listener: std::os::unix::net::UnixListener,
    role: Role,
    ctx: ServerContext,
) {
    for incoming in listener.incoming() {
        if ctx.shutdown.is_requested() {
            break;
        }
        let Ok(stream) = incoming else {
            if ctx.shutdown.is_requested() {
                break;
            }
            continue;
        };
        let Ok(identity) = unix_ipc::authenticate_unix_peer(&stream) else {
            let _ = stream.shutdown(std::net::Shutdown::Both);
            continue;
        };
        attach_unix_peer(stream, role, identity, ctx.clone());
    }
}

#[cfg(unix)]
mod test_control {
    use super::*;
    use serde::Deserialize;
    use std::io::BufRead;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};

    static SWITCH_SEQ: AtomicU64 = AtomicU64::new(1);

    fn default_true() -> bool {
        true
    }

    fn default_any() -> String {
        "any".into()
    }

    #[derive(Deserialize)]
    #[serde(tag = "op", rename_all = "snake_case")]
    enum ControlRequest {
        Focus {
            pid: u32,
            #[serde(default)]
            app: Option<String>,
        },
        ClearFocus,
        InternalSwitch {
            pid: u32,
            #[serde(default)]
            app: Option<String>,
        },
        Group {
            app: String,
            pids: Vec<u32>,
        },
        PolicyReset,
        DenyOp {
            #[serde(default = "default_any")]
            role: String,
            target_op: String,
            #[serde(default)]
            pid: Option<u32>,
        },
        DenyFeature {
            feature: String,
        },
        OmitTarget {
            #[serde(default = "default_true")]
            omit: bool,
        },
        PolicyRejectEnd {
            #[serde(default = "default_true")]
            reject: bool,
        },
        SetMaxSessions {
            value: usize,
        },
        SetMaxConns {
            value: usize,
        },
        SetSecurityLevels {
            levels: Vec<String>,
        },
        SetProviderSecurity {
            provider: String,
            security: String,
        },
        SetAppSecurity {
            pid: u32,
            #[serde(default)]
            min_security: Option<String>,
        },
        TriggerStart,
        GracefulShutdown,
    }

    pub fn start(sock_path: PathBuf, ctx: ServerContext) -> io::Result<()> {
        if let Some(parent) = sock_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let _ = fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path)?;
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;
        ctx.shutdown.register_cleanup(sock_path);

        thread::Builder::new()
            .name("dictation-test-control".into())
            .spawn(move || {
                for incoming in listener.incoming() {
                    if ctx.shutdown.is_requested() {
                        break;
                    }
                    let Ok(stream) = incoming else {
                        break;
                    };
                    if !unix_ipc::verify_same_uid(&stream) {
                        continue;
                    }
                    let client_ctx = ctx.clone();
                    thread::spawn(move || handle_client(stream, client_ctx));
                }
            })?;
        Ok(())
    }

    fn handle_client(mut stream: UnixStream, ctx: ServerContext) {
        let Ok(read_stream) = stream.try_clone() else {
            return;
        };
        let mut reader = BufReader::new(read_stream);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let req: ControlRequest = match serde_json::from_str(trimmed) {
                Ok(r) => r,
                Err(err) => {
                    let reply = serde_json::json!({ "error": format!("invalid control request: {err}") });
                    let _ = writeln!(stream, "{reply}");
                    let _ = stream.flush();
                    continue;
                }
            };

            if matches!(req, ControlRequest::GracefulShutdown) {
                ctx.shutdown
                    .perform_graceful_shutdown(&ctx.state, &ctx.expiry_wake);
                let _ = writeln!(stream, "{{\"ok\":true}}");
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
                ctx.shutdown.signal_exit();
                break;
            }

            let res: Result<(), String> = {
                let mut s = ctx.state.lock().unwrap();
                let before = s.core.next_deadline();
                let outcome = apply_control(&mut s.core, req);
                s.flush();
                if s.core.next_deadline() != before {
                    ctx.expiry_wake.notify_one();
                }
                outcome
            };

            let reply = match res {
                Ok(()) => "{\"ok\":true}".to_string(),
                Err(msg) => serde_json::json!({ "error": msg }).to_string(),
            };
            if writeln!(stream, "{reply}").is_err() || stream.flush().is_err() {
                break;
            }
        }
    }

    fn apply_control(core: &mut Core, req: ControlRequest) -> Result<(), String> {
        match req {
            ControlRequest::Focus { pid, app } => {
                let instance =
                    core.resolve_focus_instance(pid, crate::focus::resolve_app_instance(pid));
                let executable_path = crate::focus::resolve_executable_path(pid);
                let window = app.unwrap_or_else(|| format!("test-focus-{pid}"));
                core.observe_activation_with_pid(
                    instance,
                    window,
                    Some(pid),
                    executable_path,
                    Instant::now(),
                );
                Ok(())
            }
            ControlRequest::ClearFocus => {
                core.clear_focus();
                Ok(())
            }
            ControlRequest::InternalSwitch { pid, app } => {
                let seq = SWITCH_SEQ.fetch_add(1, Ordering::Relaxed);
                let instance =
                    core.resolve_focus_instance(pid, crate::focus::resolve_app_instance(pid));
                let executable_path = crate::focus::resolve_executable_path(pid);
                let window = format!(
                    "{}-win-{seq}",
                    app.unwrap_or_else(|| format!("test-internal-{pid}"))
                );
                core.observe_internal_switch_with_pid(
                    instance,
                    window,
                    Some(pid),
                    executable_path,
                    Instant::now(),
                );
                Ok(())
            }
            ControlRequest::Group { app, pids } => {
                core.group_pids(app, &pids);
                Ok(())
            }
            ControlRequest::PolicyReset => {
                core.policy_reset();
                Ok(())
            }
            ControlRequest::DenyOp {
                role,
                target_op,
                pid,
            } => {
                let parsed_role = match role.as_str() {
                    "consumer" => Some(Role::Consumer),
                    "provider" => Some(Role::Provider),
                    "any" => None,
                    other => return Err(format!("unknown role '{other}'")),
                };
                core.policy_deny_op(parsed_role, target_op, pid);
                Ok(())
            }
            ControlRequest::DenyFeature { feature } => {
                core.policy_deny_feature(feature);
                Ok(())
            }
            ControlRequest::OmitTarget { omit } => {
                core.policy_omit_target(omit);
                Ok(())
            }
            ControlRequest::PolicyRejectEnd { reject } => {
                core.policy_reject_end(reject);
                Ok(())
            }
            ControlRequest::SetMaxSessions { value } => {
                core.policy_set_max_sessions(value);
                Ok(())
            }
            ControlRequest::SetMaxConns { value } => {
                core.policy_set_max_conns(value);
                Ok(())
            }
            ControlRequest::SetSecurityLevels { levels } => {
                core.policy_set_security_levels(levels)
            }
            ControlRequest::SetProviderSecurity { provider, security } => {
                core.policy_set_provider_security(provider, security)
            }
            ControlRequest::SetAppSecurity { pid, min_security } => {
                core.policy_set_app_security(pid, min_security)
            }
            ControlRequest::TriggerStart => {
                core.trigger_start(Instant::now())
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            }
            ControlRequest::GracefulShutdown => Ok(()),
        }
    }
}

/// Resolve and validate the Broker policy file from explicit `--policy <path>`,
/// `DICTATION_BROKER_POLICY`, or `$DICTATION_API_HOME/policy.json` if present.
pub fn load_policy(
    home: &Path,
    explicit_path: Option<&Path>,
) -> Result<BrokerPolicy, Box<dyn std::error::Error>> {
    if let Some(path) = explicit_path {
        return BrokerPolicy::from_json_file(path);
    }
    if let Some(env_path) =
        std::env::var_os("DICTATION_BROKER_POLICY").filter(|v| !v.is_empty())
    {
        return BrokerPolicy::from_json_file(Path::new(&env_path));
    }
    let default_path = home.join("policy.json");
    if default_path.exists() {
        return BrokerPolicy::from_json_file(&default_path);
    }
    Ok(BrokerPolicy::default())
}

/// Start the DDP 0.1 Broker daemon using `home` as `$DICTATION_API_HOME`.
pub fn run(home: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let policy = load_policy(home, None)?;
    run_with_policy(home, policy)
}

/// Start the DDP 0.1 Broker daemon with an explicit validated [`BrokerPolicy`].
pub fn run_with_policy(
    home: &Path,
    policy: BrokerPolicy,
) -> Result<(), Box<dyn std::error::Error>> {
    policy.validate()?;

    fs::create_dir_all(home)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(home, fs::Permissions::from_mode(0o700))?;
    }

    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(home.join("broker.lock"))?;
    fs2::FileExt::try_lock_exclusive(&lock)?;

    let state = Arc::new(Mutex::new(State {
        core: Core::with_policy(policy),
        ..State::default()
    }));
    let expiry_wake = Arc::new(Condvar::new());
    let shutdown = Arc::new(ShutdownCoordinator::new());
    let ctx = ServerContext {
        state: Arc::clone(&state),
        expiry_wake: Arc::clone(&expiry_wake),
        shutdown: Arc::clone(&shutdown),
    };

    #[cfg(unix)]
    let (consumer_listener, provider_listener, endpoint) = {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let consumer_sock = home.join("consumer.sock");
        let provider_sock = home.join("provider.sock");
        let _ = fs::remove_file(&consumer_sock);
        let _ = fs::remove_file(&provider_sock);

        let consumer_listener = UnixListener::bind(&consumer_sock)?;
        fs::set_permissions(&consumer_sock, fs::Permissions::from_mode(0o600))?;
        let provider_listener = UnixListener::bind(&provider_sock)?;
        fs::set_permissions(&provider_sock, fs::Permissions::from_mode(0o600))?;

        shutdown.register_cleanup(consumer_sock.clone());
        shutdown.register_cleanup(provider_sock.clone());

        let endpoint = Endpoint {
            major: PROTOCOL_MAJOR,
            minor: PROTOCOL_MINOR,
            transport: Transport::Unix,
            consumer: Some(consumer_sock.to_string_lossy().into_owned()),
            provider: Some(provider_sock.to_string_lossy().into_owned()),
        };
        endpoint.validate()?;
        (consumer_listener, provider_listener, endpoint)
    };

    #[cfg(windows)]
    let (consumer_pipe, provider_pipe, user_sid, endpoint) = {
        let sid = windows_ipc::current_user_sid()?;
        let consumer_pipe = format!(r"\\.\pipe\dictation-api-{sid}-consumer");
        let provider_pipe = format!(r"\\.\pipe\dictation-api-{sid}-provider");
        let endpoint = Endpoint {
            major: PROTOCOL_MAJOR,
            minor: PROTOCOL_MINOR,
            transport: Transport::NamedPipe,
            consumer: Some(consumer_pipe.clone()),
            provider: Some(provider_pipe.clone()),
        };
        endpoint.validate()?;
        (consumer_pipe, provider_pipe, sid, endpoint)
    };

    #[cfg(target_os = "macos")]
    let macos_focus = if std::env::var_os("DICTATION_API_NO_NATIVE_FOCUS").is_none() {
        if let Some(mtm) = objc2::MainThreadMarker::new() {
            Some(crate::focus::MacosFocus::setup(Arc::clone(&state), mtm))
        } else {
            eprintln!("Native macOS focus observer requires the main thread.");
            None
        }
    } else {
        None
    };

    // Opt-in test control socket (Unix only, enabled strictly when env var is set).
    #[cfg(unix)]
    if let Some(control_sock) =
        std::env::var_os("DICTATION_BROKER_TEST_CONTROL_SOCK").filter(|v| !v.is_empty())
    {
        test_control::start(PathBuf::from(control_sock), ctx.clone())?;
    }

    // Spawn expiry / watchdog thread (blocks indefinitely on Condvar when next_deadline() is None:
    // ZERO idle wakeups!).
    {
        let expiry_state = Arc::clone(&state);
        let expiry_condvar = Arc::clone(&expiry_wake);
        let expiry_shutdown = Arc::clone(&shutdown);
        thread::Builder::new()
            .name("dictation-expiry".into())
            .spawn(move || {
                let mut s = expiry_state.lock().unwrap();
                while !expiry_shutdown.is_requested() {
                    match s.core.next_deadline() {
                        None => {
                            s = expiry_condvar.wait(s).unwrap();
                        }
                        Some(deadline) => {
                            let now = Instant::now();
                            if deadline <= now {
                                s.core.expire_at(now);
                                s.flush();
                            } else {
                                let (guard, _) = expiry_condvar
                                    .wait_timeout(s, deadline.saturating_duration_since(now))
                                    .unwrap();
                                s = guard;
                            }
                        }
                    }
                }
            })?;
    }

    // Spawn IPC accept loops BEFORE publishing endpoint.json so peers connecting immediately
    // after seeing endpoint.json never race listener setup.
    #[cfg(unix)]
    {
        let c_ctx = ctx.clone();
        thread::Builder::new()
            .name("dictation-accept-consumer".into())
            .spawn(move || unix_accept_loop(consumer_listener, Role::Consumer, c_ctx))?;
        let p_ctx = ctx.clone();
        thread::Builder::new()
            .name("dictation-accept-provider".into())
            .spawn(move || unix_accept_loop(provider_listener, Role::Provider, p_ctx))?;
    }

    #[cfg(windows)]
    {
        let c_ctx = ctx.clone();
        let c_sid = user_sid.clone();
        thread::Builder::new()
            .name("dictation-accept-consumer".into())
            .spawn(move || windows_ipc::accept_loop(consumer_pipe, c_sid, Role::Consumer, c_ctx))?;
        let p_ctx = ctx.clone();
        thread::Builder::new()
            .name("dictation-accept-provider".into())
            .spawn(move || windows_ipc::accept_loop(provider_pipe, user_sid, Role::Provider, p_ctx))?;
    }

    // Atomically write $DICTATION_API_HOME/endpoint.json (0600 on Unix, RFC §3.2).
    let endpoint_path = home.join("endpoint.json");
    let temporary = home.join("endpoint.tmp");
    fs::write(&temporary, serde_json::to_vec(&endpoint)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))?;
    }
    if endpoint_path.exists() {
        let _ = fs::remove_file(&endpoint_path);
    }
    fs::rename(&temporary, &endpoint_path)?;
    shutdown.register_cleanup(endpoint_path);

    // Linux D-Bus §3.3 FD bridge.
    #[cfg(target_os = "linux")]
    if std::env::var_os("DICTATION_API_NO_DBUS").is_none() {
        crate::dbus::start(ctx.clone());
    }

    // Native focus observers (Linux & Windows).
    #[cfg(not(target_os = "macos"))]
    if std::env::var_os("DICTATION_API_NO_NATIVE_FOCUS").is_none() {
        crate::focus::start(Arc::clone(&state));
    }

    // Graceful shutdown handler on SIGTERM / SIGINT (RFC §3.5, §8.2).
    {
        let sig_state = Arc::clone(&state);
        let sig_expiry = Arc::clone(&expiry_wake);
        let sig_shutdown = Arc::clone(&shutdown);
        let _ = ctrlc::set_handler(move || {
            sig_shutdown.perform_graceful_shutdown(&sig_state, &sig_expiry);
            sig_shutdown.signal_exit();
        });
    }

    // Keep the broker alive until graceful shutdown completes.
    #[cfg(target_os = "macos")]
    {
        if let Some(macos_focus) = macos_focus {
            macos_focus.run(&shutdown.started);
            drop(lock);
            return Ok(());
        }
    }

    shutdown.wait_for_exit();
    drop(lock);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outbound_queue_coalesces_live_edits_and_purges_session_updates_on_claim() {
        let queue = OutboundQueue::new();

        queue
            .try_push(OutboundFrame {
                bytes: b"ctx-1".to_vec(),
                coalesce: Some(CoalesceKey::ProviderContext("s-1".into())),
            })
            .unwrap();
        queue
            .try_push(OutboundFrame {
                bytes: b"edit-1".to_vec(),
                coalesce: Some(CoalesceKey::ProviderLiveTranscriptEdit("s-1".into())),
            })
            .unwrap();
        queue
            .try_push(OutboundFrame {
                bytes: b"other-edit".to_vec(),
                coalesce: Some(CoalesceKey::ProviderLiveTranscriptEdit("s-2".into())),
            })
            .unwrap();
        queue
            .try_push(OutboundFrame {
                bytes: b"edit-2".to_vec(),
                coalesce: Some(CoalesceKey::ProviderLiveTranscriptEdit("s-1".into())),
            })
            .unwrap();
        queue
            .try_push(OutboundFrame {
                bytes: b"control".to_vec(),
                coalesce: None,
            })
            .unwrap();

        // Coalescing replaced edit-1 with edit-2 while preserving ctx-1, s-2's edit, and control.
        assert_eq!(queue.inner.lock().unwrap().entries.len(), 4);

        // Purging s-1 drops both s-1's Context and s-1's LiveTranscriptEdit, keeping s-2 and control.
        queue.purge_provider_session_updates("s-1");
        queue.close_graceful(Some(b"target-updated".to_vec()));

        let mut drained = Vec::new();
        while let PopResult::Frame(bytes) = queue.pop() {
            drained.push(bytes);
        }
        assert_eq!(
            drained,
            vec![
                b"other-edit".to_vec(),
                b"control".to_vec(),
                b"target-updated".to_vec()
            ]
        );
    }
}

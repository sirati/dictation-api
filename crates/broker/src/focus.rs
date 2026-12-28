//! Native desktop focus observers and platform Application Instance resolvers (RFC §3.4, Appendix A).

use crate::{
    core::{AppInstanceId, Core},
    server::State,
};
use std::{
    sync::{Arc, Mutex},
    time::Instant,
};

/// Resolve the OS-verified executable path for `pid` (RFC §5.5).
pub fn resolve_executable_path(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }

    #[cfg(target_os = "linux")]
    {
        let path = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        let text = path.to_str()?;
        let cleaned = text.strip_suffix(" (deleted)").unwrap_or(text);
        if cleaned.is_empty() {
            None
        } else {
            Some(cleaned.to_string())
        }
    }

    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn proc_pidpath(
                pid: libc::c_int,
                buffer: *mut libc::c_void,
                buffersize: u32,
            ) -> libc::c_int;
        }
        let mut buf = [0u8; 4096];
        let ret = unsafe {
            proc_pidpath(
                pid as libc::c_int,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len() as u32,
            )
        };
        if ret <= 0 {
            return None;
        }
        let len = (ret as usize).min(buf.len());
        let text = std::str::from_utf8(&buf[..len])
            .ok()?
            .trim_end_matches('\0');
        if text.is_empty() {
            None
        } else {
            Some(text.to_string())
        }
    }

    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::{
            Foundation::CloseHandle,
            System::Threading::{
                OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
            },
        };
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return None;
        }
        let mut buf = [0u16; 4096];
        let mut len = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
        unsafe {
            CloseHandle(handle);
        }
        if ok == 0 || len == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = pid;
        None
    }
}

/// Resolve the OS-verified Application Instance for `pid` (RFC §3.4, Appendix A).
///
/// Processes are grouped ONLY when the OS provides a strong per-application isolation boundary
/// (such as a non-terminal Linux per-app systemd scope or a macOS `.app` bundle owner).
/// Independent apps or test processes launched from a shared shell fall back to `Pid(pid)`.
pub fn resolve_app_instance(pid: u32) -> AppInstanceId {
    #[cfg(target_os = "linux")]
    {
        if let Ok(cgroup) = std::fs::read_to_string(format!("/proc/{pid}/cgroup")) {
            if let Some(group) = parse_linux_cgroup_app_instance(&cgroup) {
                return AppInstanceId::Group(group);
            }
        }
        AppInstanceId::Pid(pid)
    }

    #[cfg(target_os = "macos")]
    {
        macos_resolve_app_instance(pid)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        AppInstanceId::Pid(pid)
    }
}

/// Read a PID-reuse-resistant process start timestamp on Linux (`/proc/<pid>/stat` field 22).
#[cfg(target_os = "linux")]
pub fn linux_process_start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let after = stat.get(rparen + 1..)?.trim_start();
    // Field 3 is index 0; field 22 (starttime) is index 19.
    after.split_ascii_whitespace().nth(19)?.parse::<u64>().ok()
}

/// Parse `/proc/<pid>/cgroup` and extract a per-app systemd scope if and only if it represents
/// an explicit isolated application scope (excluding session, user, init, and terminal/shell scopes).
pub fn parse_linux_cgroup_app_instance(cgroup_contents: &str) -> Option<String> {
    const EXCLUDED_APPS: &[&str] = &[
        "alacritty",
        "blackbox",
        "contour",
        "foot",
        "ghostty",
        "gnome-console",
        "gnome-terminal",
        "gnome_terminal",
        "guake",
        "hyper",
        "kgx",
        "kitty",
        "konsole",
        "lxterminal",
        "mate-terminal",
        "ptyxis",
        "qterminal",
        "rio",
        "rxvt",
        "sakura",
        "screen",
        "sshd",
        "st",
        "tabby",
        "terminator",
        "tilix",
        "tmux",
        "urxvt",
        "vte-spawn",
        "warp",
        "wezterm",
        "xfce4-terminal",
        "xterm",
        "yakuake",
        "zutty",
    ];

    for line in cgroup_contents.lines() {
        let path = line.rsplit_once(':')?.1.trim();
        for segment in path.rsplit('/') {
            if !segment.ends_with(".scope") {
                continue;
            }
            // Only accept explicit per-app systemd scopes:
            // `app-<desktop>-<instance>.scope` or `app-flatpak-<id>-<instance>.scope`.
            // Excludes `session-*.scope`, `init.scope`, `vte-spawn-*.scope`, `user@*.service`, etc.
            let Some(inner) = segment
                .strip_prefix("app-")
                .and_then(|s| s.strip_suffix(".scope"))
            else {
                continue;
            };
            if inner.is_empty() {
                continue;
            }

            // Unescape basic systemd unit escaping (`\x2d` -> `-`) for matching terminal names.
            let normalized = inner.replace("\\x2d", "-").to_ascii_lowercase();

            // Check both hyphenated substrings (e.g. `gnome-terminal`, `xfce4-terminal`) and
            // individual dot/dash/underscore tokens (e.g. `org.kde.konsole`, `kitty`, `foot`).
            let is_terminal_or_shell = EXCLUDED_APPS.iter().any(|&excluded| {
                if excluded.contains('-') || excluded.contains('_') {
                    normalized.contains(excluded)
                } else {
                    normalized
                        .split(['-', '.', '_', '@'])
                        .any(|tok| tok == excluded)
                }
            }) || normalized.contains("terminal");

            if is_terminal_or_shell {
                return None;
            }
            return Some(format!("systemd:{segment}"));
        }
    }
    None
}

fn observe_pid_activation(core: &mut Core, pid: u32, window: String, now: Instant) {
    if pid == 0 {
        core.clear_focus();
        return;
    }
    let instance = core.resolve_focus_instance(pid, resolve_app_instance(pid));
    let executable_path = resolve_executable_path(pid);
    core.observe_activation_with_pid(instance, window, Some(pid), executable_path, now);
}

fn initialize_pid_focus(core: &mut Core, pid: u32, window: String, now: Instant) {
    if pid == 0 {
        return;
    }
    let instance = core.resolve_focus_instance(pid, resolve_app_instance(pid));
    let executable_path = resolve_executable_path(pid);
    core.initialize_focus_with_pid(instance, window, Some(pid), executable_path, now);
}

fn observe_pid_deactivation(core: &mut Core, pid: u32, window: &str) {
    if pid == 0 {
        return;
    }
    let instance = core.resolve_focus_instance(pid, resolve_app_instance(pid));
    core.observe_deactivation(&instance, window);
}

#[cfg(not(target_os = "macos"))]
pub fn start(state: Arc<Mutex<State>>) {
    #[cfg(target_os = "linux")]
    start_linux(state);
    #[cfg(target_os = "windows")]
    std::thread::spawn(move || windows(state));
}

#[cfg(target_os = "linux")]
fn start_linux(state: Arc<Mutex<State>>) {
    // 1. Wayland Sway IPC observer when $SWAYSOCK is present.
    let sway_active = if let Some(swaysock) =
        std::env::var_os("SWAYSOCK").filter(|v| !v.is_empty())
    {
        match std::os::unix::net::UnixStream::connect(&swaysock) {
            Ok(stream) => {
                let sway_state = state.clone();
                std::thread::Builder::new()
                    .name("dictation-focus-sway".into())
                    .spawn(move || {
                        if let Err(err) = sway_ipc_loop(stream, sway_state) {
                            eprintln!("Sway focus observer stopped: {err}");
                        }
                    })
                    .ok();
                true
            }
            Err(err) => {
                eprintln!("Sway IPC focus unavailable: {err}");
                false
            }
        }
    } else {
        false
    };

    // 2. X11 / XWayland observer when $DISPLAY is present (skipped when Sway IPC is active,
    // because Sway IPC already tracks both native Wayland and XWayland windows authoritatively).
    if !sway_active
        && std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
    {
        let x11_state = state.clone();
        let wayland_present =
            std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        std::thread::Builder::new()
            .name("dictation-focus-x11".into())
            .spawn(move || {
                if let Err(err) = x11_focus_loop(x11_state, wayland_present) {
                    eprintln!("X11 focus observer unavailable: {err}");
                }
            })
            .ok();
    }

    // 3. AT-SPI2 observer (GNOME, KDE, Wayland GTK/Qt/Electron toolkits).
    let atspi_state = state;
    std::thread::Builder::new()
        .name("dictation-focus-atspi".into())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("accessibility runtime");
            if let Err(error) = runtime.block_on(linux_atspi(atspi_state)) {
                eprintln!("Accessibility focus unavailable: {error}");
            }
        })
        .ok();
}

#[cfg(target_os = "linux")]
fn sway_ipc_loop(
    mut stream: std::os::unix::net::UnixStream,
    state: Arc<Mutex<State>>,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::{Read, Write};

    const MAGIC: &[u8; 6] = b"i3-ipc";
    const IPC_SUBSCRIBE: u32 = 2;
    const IPC_GET_TREE: u32 = 4;
    const EVENT_WINDOW: u32 = 0x8000_0003;

    fn send_msg(
        stream: &mut std::os::unix::net::UnixStream,
        msg_type: u32,
        payload: &[u8],
    ) -> std::io::Result<()> {
        let mut header = [0u8; 14];
        header[..6].copy_from_slice(MAGIC);
        header[6..10].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        header[10..14].copy_from_slice(&msg_type.to_le_bytes());
        stream.write_all(&header)?;
        stream.write_all(payload)?;
        stream.flush()
    }

    fn recv_msg(
        stream: &mut std::os::unix::net::UnixStream,
    ) -> std::io::Result<(u32, serde_json::Value)> {
        let mut header = [0u8; 14];
        stream.read_exact(&mut header)?;
        if &header[..6] != MAGIC {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid i3-ipc magic",
            ));
        }
        let len = u32::from_le_bytes(header[6..10].try_into().unwrap()) as usize;
        let msg_type = u32::from_le_bytes(header[10..14].try_into().unwrap());
        if len > 16 * 1024 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "i3-ipc message too large",
            ));
        }
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload)?;
        let val = serde_json::from_slice(&payload)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok((msg_type, val))
    }

    fn find_focused_node(node: &serde_json::Value) -> Option<(u32, String)> {
        for key in ["nodes", "floating_nodes"] {
            if let Some(children) = node.get(key).and_then(serde_json::Value::as_array) {
                for child in children {
                    if let Some(found) = find_focused_node(child) {
                        return Some(found);
                    }
                }
            }
        }
        if node.get("focused").and_then(serde_json::Value::as_bool) == Some(true) {
            let pid = node
                .get("pid")
                .and_then(serde_json::Value::as_u64)
                .and_then(|p| u32::try_from(p).ok())
                .unwrap_or(0);
            let id = node
                .get("id")
                .and_then(serde_json::Value::as_i64)
                .map(|i| format!("sway:{i}"))
                .unwrap_or_else(|| "sway:0".into());
            return Some((pid, id));
        }
        None
    }

    // Query initial focused window before subscribing to events.
    send_msg(&mut stream, IPC_GET_TREE, b"")?;
    let (_, tree) = recv_msg(&mut stream)?;
    if let Some((pid, win)) = find_focused_node(&tree) {
        if pid > 0 {
            let mut s = state.lock().unwrap();
            initialize_pid_focus(&mut s.core, pid, win, Instant::now());
        }
    }

    send_msg(&mut stream, IPC_SUBSCRIBE, br#"["window"]"#)?;
    let _ = recv_msg(&mut stream)?;

    loop {
        let (msg_type, payload) = recv_msg(&mut stream)?;
        if msg_type != EVENT_WINDOW {
            continue;
        }
        let change = payload
            .get("change")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if change != "focus" {
            continue;
        }
        let Some(container) = payload.get("container") else {
            continue;
        };
        let pid = container
            .get("pid")
            .and_then(serde_json::Value::as_u64)
            .and_then(|p| u32::try_from(p).ok())
            .unwrap_or(0);
        let win = container
            .get("id")
            .and_then(serde_json::Value::as_i64)
            .map(|i| format!("sway:{i}"))
            .unwrap_or_else(|| "sway:0".into());
        let mut s = state.lock().unwrap();
        observe_pid_activation(&mut s.core, pid, win, Instant::now());
    }
}

#[cfg(target_os = "linux")]
fn x11_focus_loop(
    state: Arc<Mutex<State>>,
    wayland_present: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use x11rb::connection::Connection as _;
    use x11rb::protocol::{
        Event,
        xproto::{Atom, AtomEnum, ChangeWindowAttributesAux, ConnectionExt as _, EventMask, Window},
    };
    use x11rb::rust_connection::RustConnection;

    let (conn, screen_num) = RustConnection::connect(None)?;
    let root = conn.setup().roots[screen_num].root;

    let net_active_window = conn
        .intern_atom(false, b"_NET_ACTIVE_WINDOW")?
        .reply()?
        .atom;
    let net_wm_pid = conn.intern_atom(false, b"_NET_WM_PID")?.reply()?.atom;

    conn.change_window_attributes(
        root,
        &ChangeWindowAttributesAux::new().event_mask(EventMask::PROPERTY_CHANGE),
    )?;
    conn.flush()?;

    fn read_u32_prop(
        conn: &RustConnection,
        window: Window,
        atom: Atom,
        expected_type: AtomEnum,
    ) -> Option<u32> {
        let reply = conn
            .get_property(false, window, atom, expected_type, 0, 1)
            .ok()?
            .reply()
            .ok()?;
        reply.value32()?.next()
    }

    let report_active = |initial: bool| {
        let win = read_u32_prop(&conn, root, net_active_window, AtomEnum::WINDOW).unwrap_or(0);
        if win == 0 {
            if !initial && !wayland_present {
                state.lock().unwrap().core.clear_focus();
            }
            return;
        }
        let pid = read_u32_prop(&conn, win, net_wm_pid, AtomEnum::CARDINAL).unwrap_or(0);
        let mut s = state.lock().unwrap();
        if initial {
            initialize_pid_focus(&mut s.core, pid, format!("x11:{win}"), Instant::now());
        } else if pid > 0 || !wayland_present {
            observe_pid_activation(&mut s.core, pid, format!("x11:{win}"), Instant::now());
        }
    };

    report_active(true);

    loop {
        let event = conn.wait_for_event()?;
        if let Event::PropertyNotify(ev) = event {
            if ev.window == root && ev.atom == net_active_window {
                report_active(false);
            }
        }
    }
}

#[cfg(target_os = "linux")]
async fn linux_atspi(state: Arc<Mutex<State>>) -> Result<(), Box<dyn std::error::Error>> {
    use futures_util::StreamExt;

    let session = zbus::Connection::session().await?;
    let bus = zbus::Proxy::new(&session, "org.a11y.Bus", "/org/a11y/bus", "org.a11y.Bus").await?;
    let address: String = bus.call("GetAddress", &()).await?;
    let connection = zbus::connection::Builder::address(address.as_str())?
        .build()
        .await?;
    let registry = zbus::Proxy::new(
        &connection,
        "org.a11y.atspi.Registry",
        "/org/a11y/atspi/registry",
        "org.a11y.atspi.Registry",
    )
    .await?;
    let rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .interface("org.a11y.atspi.Event.Window")?
        .build();
    let windows = zbus::MessageStream::for_match_rule(rule, &connection, Some(128)).await?;
    let object_rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .interface("org.a11y.atspi.Event.Object")?
        .member("StateChanged")?
        .arg(0, "focused")?
        .build();
    let objects = zbus::MessageStream::for_match_rule(object_rule, &connection, Some(128)).await?;
    let mut signals = futures_util::stream::select(windows, objects);
    for event in [
        "window:activate",
        "window:deactivate",
        "object:state-changed:focused",
    ] {
        let _: () = registry
            .call("RegisterEvent", &(event, Vec::<String>::new(), ""))
            .await?;
    }
    let dbus = zbus::fdo::DBusProxy::new(&connection).await?;
    if let Ok(Some((pid, window))) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        initial_linux_focus(&connection),
    )
    .await
    {
        let mut s = state.lock().unwrap();
        initialize_pid_focus(&mut s.core, pid, window, Instant::now());
    }
    while let Some(Ok(message)) = signals.next().await {
        let header = message.header();
        let Some(sender) = header.sender() else {
            continue;
        };
        let Some(path) = header.path() else { continue };
        let Some(member) = header.member() else {
            continue;
        };
        let Ok(pid) = dbus
            .get_connection_unix_process_id(sender.to_owned().into())
            .await
        else {
            continue;
        };
        let mut s = state.lock().unwrap();
        match member.as_str() {
            "Activate" => {
                observe_pid_activation(&mut s.core, pid, path.to_string(), Instant::now());
            }
            "Deactivate" => observe_pid_deactivation(&mut s.core, pid, path.as_str()),
            "StateChanged" => {
                if let Ok(body) = message
                    .body()
                    .deserialize::<zbus::zvariant::Structure<'_>>()
                {
                    let enabled = body
                        .fields()
                        .get(1)
                        .and_then(|value| i32::try_from(value).ok());
                    if enabled == Some(1) {
                        observe_pid_activation(&mut s.core, pid, path.to_string(), Instant::now());
                    } else if enabled == Some(0) {
                        observe_pid_deactivation(&mut s.core, pid, path.as_str());
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn initial_linux_focus(connection: &zbus::Connection) -> Option<(u32, String)> {
    type Reference = (String, zbus::zvariant::OwnedObjectPath);
    let registry = zbus::Proxy::new(
        connection,
        "org.a11y.atspi.Registry",
        "/org/a11y/atspi/accessible/root",
        "org.a11y.atspi.Accessible",
    )
    .await
    .ok()?;
    let applications: Vec<Reference> = registry.call("GetChildren", &()).await.ok()?;
    let dbus = zbus::fdo::DBusProxy::new(connection).await.ok()?;
    for (name, path) in applications.into_iter().take(128) {
        let Ok(application) = zbus::Proxy::new(
            connection,
            name.as_str(),
            path.as_str(),
            "org.a11y.atspi.Accessible",
        )
        .await
        else {
            continue;
        };
        let Ok(windows) = application
            .call::<_, _, Vec<Reference>>("GetChildren", &())
            .await
        else {
            continue;
        };
        for (name, path) in windows.into_iter().take(128) {
            let Ok(window) = zbus::Proxy::new(
                connection,
                name.as_str(),
                path.as_str(),
                "org.a11y.atspi.Accessible",
            )
            .await
            else {
                continue;
            };
            let Ok(states) = window.call::<_, _, Vec<u32>>("GetState", &()).await else {
                continue;
            };
            // AT-SPI STATE_ACTIVE is bit 1. Only top-level windows are inspected.
            if states.first().is_some_and(|word| word & 2 != 0) {
                let bus_name = zbus::names::BusName::try_from(name.as_str()).ok()?;
                let pid = dbus.get_connection_unix_process_id(bus_name).await.ok()?;
                return Some((pid, path.to_string()));
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn windows_resolve_window_pid(hwnd: windows_sys::Win32::Foundation::HWND) -> u32 {
    use windows_sys::Win32::{
        Foundation::{BOOL, CloseHandle, HWND, LPARAM},
        System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
        },
        UI::WindowsAndMessaging::{EnumChildWindows, GetClassNameW, GetWindowThreadProcessId},
    };

    let mut pid = 0u32;
    if hwnd.is_null() {
        return 0;
    }
    unsafe {
        GetWindowThreadProcessId(hwnd, &mut pid);
    }
    if pid == 0 {
        return 0;
    }

    // Associate UWP/WinUI ApplicationFrameHost.exe windows with their hosted CoreWindow child PID.
    let is_app_frame_host = unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            false
        } else {
            let mut buf = [0u16; 512];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
            CloseHandle(handle);
            if ok != 0 {
                let path = String::from_utf16_lossy(&buf[..len as usize]);
                path.rsplit(['\\', '/'])
                    .next()
                    .is_some_and(|name| name.eq_ignore_ascii_case("ApplicationFrameHost.exe"))
            } else {
                false
            }
        }
    };

    if !is_app_frame_host {
        return pid;
    }

    struct ChildSearch {
        host_pid: u32,
        core_window_pid: u32,
        fallback_pid: u32,
    }

    unsafe extern "system" fn enum_child(child: HWND, lparam: LPARAM) -> BOOL {
        let search = unsafe { &mut *(lparam as *mut ChildSearch) };
        let mut child_pid = 0u32;
        unsafe {
            GetWindowThreadProcessId(child, &mut child_pid);
        }
        if child_pid != 0 && child_pid != search.host_pid {
            let mut class_buf = [0u16; 128];
            let len = unsafe { GetClassNameW(child, class_buf.as_mut_ptr(), class_buf.len() as i32) };
            if len > 0 {
                let class_name = String::from_utf16_lossy(&class_buf[..len as usize]);
                if class_name == "Windows.UI.Core.CoreWindow" {
                    search.core_window_pid = child_pid;
                    return 0;
                }
            }
            if search.fallback_pid == 0 {
                search.fallback_pid = child_pid;
            }
        }
        1
    }

    let mut search = ChildSearch {
        host_pid: pid,
        core_window_pid: 0,
        fallback_pid: 0,
    };
    unsafe {
        EnumChildWindows(hwnd, Some(enum_child), (&mut search as *mut ChildSearch) as LPARAM);
    }
    if search.core_window_pid != 0 {
        search.core_window_pid
    } else if search.fallback_pid != 0 {
        search.fallback_pid
    } else {
        pid
    }
}

#[cfg(target_os = "windows")]
fn windows(state: Arc<Mutex<State>>) {
    use std::cell::RefCell;
    use windows_sys::Win32::{
        Foundation::HWND,
        UI::{
            Accessibility::{HWINEVENTHOOK, SetWinEventHook, UnhookWinEvent},
            WindowsAndMessaging::{
                DispatchMessageW, EVENT_SYSTEM_FOREGROUND, GetForegroundWindow, GetMessageW, MSG,
                TranslateMessage, WINEVENT_OUTOFCONTEXT, WINEVENT_SKIPOWNPROCESS,
            },
        },
    };

    thread_local! {
        static WINDOWS_STATE: RefCell<Option<Arc<Mutex<State>>>> = const { RefCell::new(None) };
    }

    unsafe extern "system" fn win_event_proc(
        _hook: HWINEVENTHOOK,
        _event: u32,
        hwnd: HWND,
        _id_object: i32,
        _id_child: i32,
        _id_event_thread: u32,
        _time: u32,
    ) {
        let fg = unsafe { GetForegroundWindow() };
        let target = if !fg.is_null() { fg } else { hwnd };
        let pid = windows_resolve_window_pid(target);
        WINDOWS_STATE.with(|slot| {
            if let Some(state) = slot.borrow().as_ref() {
                let mut s = state.lock().unwrap();
                observe_pid_activation(
                    &mut s.core,
                    pid,
                    format!("hwnd:{}", target as usize),
                    Instant::now(),
                );
            }
        });
    }

    WINDOWS_STATE.with(|slot| *slot.borrow_mut() = Some(state.clone()));
    let hook = unsafe {
        SetWinEventHook(
            EVENT_SYSTEM_FOREGROUND,
            EVENT_SYSTEM_FOREGROUND,
            std::ptr::null_mut(),
            Some(win_event_proc),
            0,
            0,
            WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
        )
    };
    if hook.is_null() {
        eprintln!("Windows foreground focus hook unavailable.");
        WINDOWS_STATE.with(|slot| *slot.borrow_mut() = None);
        return;
    }
    let window = unsafe { GetForegroundWindow() };
    if !window.is_null() {
        let pid = windows_resolve_window_pid(window);
        if pid != 0 {
            let mut s = state.lock().unwrap();
            initialize_pid_focus(
                &mut s.core,
                pid,
                format!("hwnd:{}", window as usize),
                Instant::now(),
            );
        }
    }
    let mut message: MSG = unsafe { std::mem::zeroed() };
    while unsafe { GetMessageW(&mut message, std::ptr::null_mut(), 0, 0) } > 0 {
        unsafe {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    unsafe {
        UnhookWinEvent(hook);
    }
    WINDOWS_STATE.with(|slot| *slot.borrow_mut() = None);
}

#[cfg(target_os = "macos")]
pub fn macos_process_start_time(pid: u32) -> Option<u64> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let ret = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
            size,
        )
    };
    if ret == size {
        Some(
            info.pbi_start_tvsec
                .saturating_mul(1_000_000)
                .saturating_add(info.pbi_start_tvusec),
        )
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn macos_resolve_app_instance(pid: u32) -> AppInstanceId {
    use objc2_app_kit::NSRunningApplication;

    objc2::rc::autoreleasepool(|_| {
        let mut current = pid;
        for _ in 0..32 {
            if current <= 1 {
                break;
            }
            if let Some(app) =
                NSRunningApplication::runningApplicationWithProcessIdentifier(current as libc::pid_t)
            {
                if app.bundleIdentifier().is_some() {
                    return AppInstanceId::Group(format!("macos-app:{current}"));
                }
            }
            let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
            let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
            let ret = unsafe {
                libc::proc_pidinfo(
                    current as libc::c_int,
                    libc::PROC_PIDTBSDINFO,
                    0,
                    (&mut info as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
                    size,
                )
            };
            if ret != size || info.pbi_ppid <= 1 || info.pbi_ppid == current {
                break;
            }
            current = info.pbi_ppid;
        }
        AppInstanceId::Pid(pid)
    })
}

#[cfg(target_os = "macos")]
pub struct MacosFocus {
    workspace: objc2::rc::Retained<objc2_app_kit::NSWorkspace>,
    center: objc2::rc::Retained<objc2_foundation::NSNotificationCenter>,
    activate_observer:
        objc2::rc::Retained<objc2::runtime::ProtocolObject<dyn objc2_foundation::NSObjectProtocol>>,
    deactivate_observer:
        objc2::rc::Retained<objc2::runtime::ProtocolObject<dyn objc2_foundation::NSObjectProtocol>>,
    keepalive_port: objc2::rc::Retained<objc2_foundation::NSPort>,
}

#[cfg(target_os = "macos")]
impl MacosFocus {
    pub fn setup(state: Arc<Mutex<State>>, _mtm: objc2::MainThreadMarker) -> Self {
        use block2::RcBlock;
        use objc2::runtime::AnyObject;
        use objc2_app_kit::{
            NSRunningApplication, NSWorkspace, NSWorkspaceApplicationKey,
            NSWorkspaceDidActivateApplicationNotification,
            NSWorkspaceDidDeactivateApplicationNotification,
        };
        use objc2_foundation::{NSDefaultRunLoopMode, NSNotification, NSPort, NSRunLoop};
        use std::ptr::NonNull;

        fn notification_pid(notification: &NSNotification) -> Option<u32> {
            let user_info = notification.userInfo()?;
            let key: &AnyObject = unsafe { NSWorkspaceApplicationKey }.as_ref();
            let application = user_info
                .objectForKey(key)?
                .downcast::<NSRunningApplication>()
                .ok()?;
            u32::try_from(application.processIdentifier())
                .ok()
                .filter(|&pid| pid > 0)
        }

        fn frontmost_pid(workspace: &NSWorkspace) -> Option<u32> {
            workspace
                .frontmostApplication()
                .and_then(|app| u32::try_from(app.processIdentifier()).ok())
                .filter(|&pid| pid > 0)
        }

        objc2::rc::autoreleasepool(|_| {
            let workspace = NSWorkspace::sharedWorkspace();
            let center = workspace.notificationCenter();

            let activate_state = state.clone();
            let activate_ws = workspace.clone();
            let activate_block = RcBlock::new(move |notification: NonNull<NSNotification>| {
                objc2::rc::autoreleasepool(|_| {
                    let notification = unsafe { notification.as_ref() };
                    let pid = frontmost_pid(&activate_ws)
                        .or_else(|| notification_pid(notification))
                        .unwrap_or(0);
                    let mut s = activate_state.lock().unwrap();
                    observe_pid_activation(&mut s.core, pid, pid.to_string(), Instant::now());
                });
            });
            let activate_observer = unsafe {
                center.addObserverForName_object_queue_usingBlock(
                    Some(NSWorkspaceDidActivateApplicationNotification),
                    None,
                    None,
                    &activate_block,
                )
            };

            let deactivate_state = state.clone();
            let deactivate_block = RcBlock::new(move |notification: NonNull<NSNotification>| {
                objc2::rc::autoreleasepool(|_| {
                    let notification = unsafe { notification.as_ref() };
                    if let Some(pid) = notification_pid(notification) {
                        let mut s = deactivate_state.lock().unwrap();
                        observe_pid_deactivation(&mut s.core, pid, &pid.to_string());
                    }
                });
            });
            let deactivate_observer = unsafe {
                center.addObserverForName_object_queue_usingBlock(
                    Some(NSWorkspaceDidDeactivateApplicationNotification),
                    None,
                    None,
                    &deactivate_block,
                )
            };

            if let Some(pid) = frontmost_pid(&workspace) {
                let mut s = state.lock().unwrap();
                initialize_pid_focus(&mut s.core, pid, pid.to_string(), Instant::now());
            }

            let keepalive_port = NSPort::port();
            let run_loop = NSRunLoop::currentRunLoop();
            unsafe {
                run_loop.addPort_forMode(&keepalive_port, NSDefaultRunLoopMode);
            }

            Self {
                workspace,
                center,
                activate_observer,
                deactivate_observer,
                keepalive_port,
            }
        })
    }

    pub fn run(self, stopped: &std::sync::atomic::AtomicBool) {
        if !stopped.load(std::sync::atomic::Ordering::Acquire) {
            objc2_core_foundation::CFRunLoop::run();
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for MacosFocus {
    fn drop(&mut self) {
        use objc2_foundation::{NSDefaultRunLoopMode, NSRunLoop};
        let _ = &self.workspace;
        objc2::rc::autoreleasepool(|_| unsafe {
            self.center.removeObserver(self.activate_observer.as_ref());
            self.center
                .removeObserver(self.deactivate_observer.as_ref());
            NSRunLoop::currentRunLoop()
                .removePort_forMode(&self.keepalive_port, NSDefaultRunLoopMode);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::parse_linux_cgroup_app_instance;

    #[test]
    fn linux_cgroup_groups_app_scopes_and_excludes_shells_and_sessions() {
        assert_eq!(
            parse_linux_cgroup_app_instance(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.mozilla.firefox-1234.scope\n"
            ),
            Some("systemd:app-org.mozilla.firefox-1234.scope".into())
        );
        assert_eq!(
            parse_linux_cgroup_app_instance(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-com.slack.Slack-99.scope\n"
            ),
            Some("systemd:app-flatpak-com.slack.Slack-99.scope".into())
        );
        assert_eq!(
            parse_linux_cgroup_app_instance(
                "0::/user.slice/user-1000.slice/session-2.scope\n"
            ),
            None
        );
        assert_eq!(
            parse_linux_cgroup_app_instance(
                "0::/user.slice/user-1000.slice/user@1000.service/init.scope\n"
            ),
            None
        );
        for excluded in [
            "app-kitty-123.scope",
            "app-alacritty-456.scope",
            "app-foot-789.scope",
            "app-org.gnome.Terminal-12.scope",
            "app-org.kde.konsole-34.scope",
            "app-tmux-56.scope",
            "app-com.mitchellh.ghostty-78.scope",
            "vte-spawn-abc.scope",
        ] {
            let cg = format!(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/{excluded}\n"
            );
            assert_eq!(
                parse_linux_cgroup_app_instance(&cg),
                None,
                "scope {excluded} should not be grouped"
            );
        }
    }
}

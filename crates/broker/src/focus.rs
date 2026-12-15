//! Native focus observers supplement cooperative application reports.
use crate::server::State;
use std::sync::{Arc, Mutex};
#[cfg(not(target_os = "macos"))]
pub fn start(state: Arc<Mutex<State>>) {
    #[cfg(target_os = "linux")]
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("accessibility runtime");
        if let Err(error) = runtime.block_on(linux(state)) {
            eprintln!(
                "Accessibility focus unavailable: {error}. Explicit application reports remain available."
            );
        }
    });
    #[cfg(target_os = "windows")]
    std::thread::spawn(move || windows(state));
}

#[cfg(target_os = "windows")]
fn windows(state: Arc<Mutex<State>>) {
    use std::cell::RefCell;
    use windows_sys::Win32::{
        Foundation::HWND,
        UI::{
            Accessibility::{HWINEVENTHOOK, SetWinEventHook, UnhookWinEvent},
            WindowsAndMessaging::{
                DispatchMessageW, EVENT_SYSTEM_FOREGROUND, GetForegroundWindow, GetMessageW,
                GetWindowThreadProcessId, MSG, TranslateMessage, WINEVENT_OUTOFCONTEXT,
                WINEVENT_SKIPOWNPROCESS,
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
        let mut pid = 0u32;
        if !hwnd.is_null() {
            unsafe {
                GetWindowThreadProcessId(hwnd, &mut pid);
            }
        }
        WINDOWS_STATE.with(|slot| {
            if let Some(state) = slot.borrow().as_ref() {
                state
                    .lock()
                    .unwrap()
                    .core
                    .observe_activation(pid, format!("{}", hwnd as usize));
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
        eprintln!(
            "Windows foreground focus hook unavailable. Explicit application reports remain available."
        );
        WINDOWS_STATE.with(|slot| *slot.borrow_mut() = None);
        return;
    }
    let window = unsafe { GetForegroundWindow() };
    if !window.is_null() {
        let mut pid = 0u32;
        unsafe {
            GetWindowThreadProcessId(window, &mut pid);
        }
        if pid != 0 {
            state
                .lock()
                .unwrap()
                .core
                .initialize_focus(pid, format!("{}", window as usize));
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

        objc2::rc::autoreleasepool(|_| {
            let workspace = NSWorkspace::sharedWorkspace();
            let center = workspace.notificationCenter();

            let activate_state = state.clone();
            let activate_block = RcBlock::new(move |notification: NonNull<NSNotification>| {
                objc2::rc::autoreleasepool(|_| {
                    let notification = unsafe { notification.as_ref() };
                    let pid = notification_pid(notification).unwrap_or(0);
                    activate_state
                        .lock()
                        .unwrap()
                        .core
                        .observe_activation(pid, pid.to_string());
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
                        deactivate_state
                            .lock()
                            .unwrap()
                            .core
                            .observe_deactivation(pid, &pid.to_string());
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

            if let Some(pid) = workspace
                .frontmostApplication()
                .and_then(|application| u32::try_from(application.processIdentifier()).ok())
                .filter(|&pid| pid > 0)
            {
                state
                    .lock()
                    .unwrap()
                    .core
                    .initialize_focus(pid, pid.to_string());
            }

            // Attach an inert Mach port so CFRunLoop::run blocks indefinitely
            // instead of returning immediately if no other run-loop sources are attached.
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
#[cfg(target_os = "linux")]
async fn linux(state: Arc<Mutex<State>>) -> Result<(), Box<dyn std::error::Error>> {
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
        state.lock().unwrap().core.initialize_focus(pid, window);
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
            "Activate" => s.core.observe_activation(pid, path.to_string()),
            "Deactivate" => s.core.observe_deactivation(pid, path.as_str()),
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
                        s.core.observe_activation(pid, path.to_string());
                    } else if enabled == Some(0) {
                        s.core.observe_deactivation(pid, path.as_str());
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

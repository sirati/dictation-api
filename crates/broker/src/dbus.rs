//! Optional Linux D-Bus file descriptor bridge (RFC §3.3).
//!
//! Exposes `org.dictationapi.Broker` at `/org/dictationapi/Broker` with two interfaces:
//! - `org.dictationapi.Consumer`: `Connect() -> (h unix_fd)`
//! - `org.dictationapi.Provider`: `Connect() -> (h unix_fd)`
//!
//! Each caller is authenticated via `org.freedesktop.DBus.GetConnectionCredentials`, verified
//! against the Broker's effective UID, and bound to a fresh `AF_UNIX` socket pair whose Broker
//! end carries the D-Bus-verified `PeerIdentity` (ignoring `SO_PEERCRED` on the pair).

use crate::{
    core::PeerIdentity,
    focus::{linux_process_start_time, resolve_app_instance, resolve_executable_path},
    server::{ServerContext, attach_unix_peer},
};
use dictation_protocol::Role;
use std::os::unix::net::UnixStream;
use zbus::zvariant::OwnedFd;

async fn authenticate_and_bridge(
    connection: &zbus::Connection,
    header: &zbus::message::Header<'_>,
    role: Role,
    ctx: &ServerContext,
) -> zbus::fdo::Result<OwnedFd> {
    let sender = header
        .sender()
        .ok_or_else(|| zbus::fdo::Error::AccessDenied("missing D-Bus sender".into()))?;
    let dbus = zbus::fdo::DBusProxy::new(connection)
        .await
        .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;

    let creds = dbus
        .get_connection_credentials(sender.to_owned().into())
        .await
        .map_err(|e| zbus::fdo::Error::AccessDenied(format!("credential lookup failed: {e}")))?;

    let uid = creds
        .unix_user_id()
        .ok_or_else(|| zbus::fdo::Error::AccessDenied("missing UnixUserID credential".into()))?;
    let expected_uid = unsafe { libc::geteuid() };
    if uid != expected_uid {
        return Err(zbus::fdo::Error::AccessDenied(
            "D-Bus caller UID does not match broker UID".into(),
        ));
    }

    let pid = match creds.process_id() {
        Some(pid) if pid > 0 => pid,
        _ => dbus
            .get_connection_unix_process_id(sender.to_owned().into())
            .await
            .map_err(|e| zbus::fdo::Error::AccessDenied(format!("PID lookup failed: {e}")))?,
    };
    if pid == 0 {
        return Err(zbus::fdo::Error::AccessDenied(
            "invalid zero PID for D-Bus caller".into(),
        ));
    }

    let identity = PeerIdentity {
        pid,
        start_time: linux_process_start_time(pid),
        app_instance: resolve_app_instance(pid),
        executable_path: resolve_executable_path(pid),
    };

    let (broker_end, peer_end) =
        UnixStream::pair().map_err(|e| zbus::fdo::Error::Failed(format!("socketpair failed: {e}")))?;

    // Hand the Broker end directly to the server with the D-Bus-verified PeerIdentity;
    // NEVER inspect SO_PEERCRED on the socket pair (RFC §3.3).
    attach_unix_peer(broker_end, role, identity, ctx.clone());

    let owned_fd: std::os::fd::OwnedFd = peer_end.into();
    Ok(OwnedFd::from(owned_fd))
}

struct ConsumerBridge {
    ctx: ServerContext,
}

#[zbus::interface(name = "org.dictationapi.Consumer")]
impl ConsumerBridge {
    async fn connect(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> zbus::fdo::Result<OwnedFd> {
        authenticate_and_bridge(connection, &header, Role::Consumer, &self.ctx).await
    }
}

struct ProviderBridge {
    ctx: ServerContext,
}

#[zbus::interface(name = "org.dictationapi.Provider")]
impl ProviderBridge {
    async fn connect(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
    ) -> zbus::fdo::Result<OwnedFd> {
        authenticate_and_bridge(connection, &header, Role::Provider, &self.ctx).await
    }
}

/// Start the optional Linux session D-Bus FD bridge on a background thread.
pub fn start(ctx: ServerContext) {
    let _ = std::thread::Builder::new()
        .name("dictation-dbus".into())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("D-Bus runtime");
            let result: Result<(), Box<dyn std::error::Error>> = runtime.block_on(async {
                let _connection = zbus::connection::Builder::session()?
                    .name("org.dictationapi.Broker")?
                    .serve_at(
                        "/org/dictationapi/Broker",
                        ConsumerBridge { ctx: ctx.clone() },
                    )?
                    .serve_at("/org/dictationapi/Broker", ProviderBridge { ctx })?
                    .build()
                    .await?;
                std::future::pending::<()>().await;
                Ok(())
            });
            if let Err(error) = result {
                eprintln!("D-Bus API unavailable: {error}");
            }
        });
}

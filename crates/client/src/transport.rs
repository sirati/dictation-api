//! Local IPC stream transport abstraction (`AF_UNIX` on Unix, Overlapped Named Pipe on Windows).

use std::{
    io::{self, Read, Write},
    path::Path,
};

#[cfg(unix)]
mod imp {
    use super::*;
    use std::{net::Shutdown, os::unix::net::UnixStream};

    pub struct IpcStream(UnixStream);

    impl IpcStream {
        pub fn connect(path: &Path) -> io::Result<Self> {
            UnixStream::connect(path).map(Self)
        }

        pub fn try_clone(&self) -> io::Result<Self> {
            self.0.try_clone().map(Self)
        }

        pub fn shutdown(&self) -> io::Result<()> {
            match self.0.shutdown(Shutdown::Both) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotConnected => Ok(()),
                Err(e) => Err(e),
            }
        }
    }

    impl Read for IpcStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for IpcStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::{
        ffi::c_void,
        os::windows::ffi::OsStrExt,
        ptr,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
    };

    type Handle = *mut c_void;
    type Bool = i32;
    type Dword = u32;

    const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;
    const GENERIC_READ: Dword = 0x8000_0000;
    const GENERIC_WRITE: Dword = 0x4000_0000;
    const OPEN_EXISTING: Dword = 3;
    const FILE_FLAG_OVERLAPPED: Dword = 0x4000_0000;

    const ERROR_BROKEN_PIPE: Dword = 109;
    const ERROR_NO_DATA: Dword = 232;
    const ERROR_OPERATION_ABORTED: Dword = 995;
    const ERROR_IO_PENDING: Dword = 997;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: Dword,
        offset_high: Dword,
        h_event: Handle,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: Dword,
            dw_share_mode: Dword,
            lp_security_attributes: *mut c_void,
            dw_creation_disposition: Dword,
            dw_flags_and_attributes: Dword,
            h_template_file: Handle,
        ) -> Handle;

        fn CreateEventW(
            lp_event_attributes: *mut c_void,
            b_manual_reset: Bool,
            b_initial_state: Bool,
            lp_name: *const u16,
        ) -> Handle;

        fn ReadFile(
            h_file: Handle,
            lp_buffer: *mut c_void,
            n_number_of_bytes_to_read: Dword,
            lp_number_of_bytes_read: *mut Dword,
            lp_overlapped: *mut Overlapped,
        ) -> Bool;

        fn WriteFile(
            h_file: Handle,
            lp_buffer: *const c_void,
            n_number_of_bytes_to_write: Dword,
            lp_number_of_bytes_written: *mut Dword,
            lp_overlapped: *mut Overlapped,
        ) -> Bool;

        fn GetOverlappedResult(
            h_file: Handle,
            lp_overlapped: *mut Overlapped,
            lp_number_of_bytes_transferred: *mut Dword,
            b_wait: Bool,
        ) -> Bool;

        fn CancelIoEx(h_file: Handle, lp_overlapped: *mut Overlapped) -> Bool;
        fn CloseHandle(h_object: Handle) -> Bool;
        fn GetLastError() -> Dword;
    }

    struct EventGuard(Handle);

    impl EventGuard {
        fn new() -> io::Result<Self> {
            let h = unsafe { CreateEventW(ptr::null_mut(), 1, 0, ptr::null()) };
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

    struct SharedPipe {
        handle: Handle,
        closed: AtomicBool,
    }

    // SAFETY: Windows overlapped pipe handles support concurrent ReadFile/WriteFile
    // across threads when each operation uses its own OVERLAPPED and event handle.
    unsafe impl Send for SharedPipe {}
    unsafe impl Sync for SharedPipe {}

    impl Drop for SharedPipe {
        fn drop(&mut self) {
            unsafe {
                CancelIoEx(self.handle, ptr::null_mut());
                CloseHandle(self.handle);
            }
        }
    }

    pub struct IpcStream(Arc<SharedPipe>);

    impl IpcStream {
        pub fn connect(path: &Path) -> io::Result<Self> {
            let wide: Vec<u16> = path
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    ptr::null_mut(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    ptr::null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(Arc::new(SharedPipe {
                handle,
                closed: AtomicBool::new(false),
            })))
        }

        pub fn try_clone(&self) -> io::Result<Self> {
            Ok(Self(Arc::clone(&self.0)))
        }

        pub fn shutdown(&self) -> io::Result<()> {
            self.0.closed.store(true, Ordering::Release);
            unsafe {
                CancelIoEx(self.0.handle, ptr::null_mut());
            }
            Ok(())
        }
    }

    impl Read for IpcStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() || self.0.closed.load(Ordering::Acquire) {
                return Ok(0);
            }
            let event = EventGuard::new()?;
            let mut overlapped = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: event.0,
            };
            let to_read = buf.len().min(Dword::MAX as usize) as Dword;
            let mut transferred: Dword = 0;

            let ok = unsafe {
                ReadFile(
                    self.0.handle,
                    buf.as_mut_ptr().cast::<c_void>(),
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
                    GetOverlappedResult(self.0.handle, &mut overlapped, &mut transferred, 1)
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

    impl Write for IpcStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            if self.0.closed.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "IPC stream closed",
                ));
            }
            let event = EventGuard::new()?;
            let mut overlapped = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: event.0,
            };
            let to_write = buf.len().min(Dword::MAX as usize) as Dword;
            let mut transferred: Dword = 0;

            let ok = unsafe {
                WriteFile(
                    self.0.handle,
                    buf.as_ptr().cast::<c_void>(),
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
                    GetOverlappedResult(self.0.handle, &mut overlapped, &mut transferred, 1)
                };
                if done != 0 {
                    return Ok(transferred as usize);
                }
                let err = unsafe { GetLastError() };
                if matches!(
                    err,
                    ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_OPERATION_ABORTED
                ) {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "IPC pipe broken",
                    ));
                }
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            if matches!(
                err,
                ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_OPERATION_ABORTED
            ) {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "IPC pipe broken",
                ));
            }
            Err(io::Error::from_raw_os_error(err as i32))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}

pub(crate) use imp::IpcStream;

//! What the password dialog and the Windows Hello prompts have in common: a
//! thread of their own, and getting in front of the terminal that asked.

use windows::core::{w, Owned, PCWSTR};
use windows::Win32::Foundation::{HANDLE, HWND};
use windows::Win32::System::Threading::{
    AttachThreadInput, GetCurrentThreadId,
};
use windows::Win32::UI::HiDpi::{
    SetThreadDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, CreateWindowExW, DestroyWindow, DispatchMessageW,
    FlashWindowEx, GetForegroundWindow, GetSystemMetrics,
    GetWindowThreadProcessId, MsgWaitForMultipleObjects, PeekMessageW,
    SetForegroundWindow, ShowWindow, TranslateMessage, FLASHWINFO,
    FLASHW_ALL, FLASHW_TIMERNOFG, MSG, PM_REMOVE, QS_ALLINPUT, SM_CXSCREEN,
    SM_CYSCREEN, SW_SHOW, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP,
};

/// Run `f` on a new thread, whose windows, message queue and COM state are
/// then nobody else's business.
pub fn on_ui_thread<T: Send>(
    f: impl FnOnce() -> anyhow::Result<T> + Send,
) -> anyhow::Result<T> {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                // SAFETY: only affects this thread's windows.
                unsafe {
                    SetThreadDpiAwarenessContext(
                        DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
                    );
                }
                f()
            })
            .join()
            .unwrap_or_else(|_| anyhow::bail!("the prompt crashed"))
    })
}

/// Fail instead of waiting for an answer nobody can give: a service or an SSH
/// session has no visible desktop.
pub fn ensure_desktop() -> anyhow::Result<()> {
    use windows::Win32::System::StationsAndDesktops::{
        GetProcessWindowStation, GetUserObjectInformationW, UOI_FLAGS,
        USEROBJECTFLAGS,
    };
    const WSF_VISIBLE: u32 = 1;

    let mut flags = USEROBJECTFLAGS::default();
    // SAFETY: the buffer is a USEROBJECTFLAGS, which is what UOI_FLAGS fills;
    // the window station handle is borrowed and must not be closed.
    unsafe {
        GetUserObjectInformationW(
            HANDLE(GetProcessWindowStation()?.0),
            UOI_FLAGS,
            Some((&raw mut flags).cast()),
            u32::try_from(size_of::<USEROBJECTFLAGS>()).unwrap_or(0),
            None,
        )?;
    }
    anyhow::ensure!(
        flags.dwFlags & WSF_VISIBLE != 0,
        "there is no desktop to show a prompt on; start the agent from a \
        normal Windows session (bitwarden-use stop-agent, then unlock)"
    );
    Ok(())
}

/// Put `window` in front with the keyboard focus.
///
/// Windows does not let a background process do that by itself: it only
/// flashes the taskbar. For a password prompt that is worse than a nuisance,
/// because what is typed would go to the terminal. Sharing the input state of
/// the thread that has the focus lifts the restriction.
pub fn bring_to_front(window: HWND) {
    // SAFETY: plain calls; the input queues are detached again.
    unsafe {
        let _ = SetForegroundWindow(window);
        let front = GetForegroundWindow();
        if front == window {
            return;
        }
        let me = GetCurrentThreadId();
        let other = GetWindowThreadProcessId(front, None);
        let attached = other != 0
            && other != me
            && AttachThreadInput(me, other, true).as_bool();
        let _ = BringWindowToTop(window);
        let _ = SetForegroundWindow(window);
        if attached {
            let _ = AttachThreadInput(me, other, false);
        }
        if GetForegroundWindow() != window {
            let flash = FLASHWINFO {
                cbSize: u32::try_from(size_of::<FLASHWINFO>()).unwrap_or(0),
                hwnd: window,
                dwFlags: FLASHW_ALL | FLASHW_TIMERNOFG,
                uCount: 0,
                dwTimeout: 0,
            };
            let _ = FlashWindowEx(&raw const flash);
        }
    }
}

/// An invisible window in the middle of the screen, in front of the others,
/// for system prompts that want a parent.
pub struct Owner(pub HWND);

impl Owner {
    pub fn new() -> windows::core::Result<Self> {
        // SAFETY: a predefined window class and no pointers that outlive the
        // call.
        let window = unsafe {
            CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
                w!("STATIC"),
                w!("bitwarden-use"),
                WS_POPUP,
                GetSystemMetrics(SM_CXSCREEN) / 2,
                GetSystemMetrics(SM_CYSCREEN) / 2,
                0,
                0,
                None,
                None,
                None,
                None,
            )?
        };
        // SAFETY: our own window.
        unsafe {
            let _ = ShowWindow(window, SW_SHOW);
        }
        bring_to_front(window);
        Ok(Self(window))
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        // SAFETY: created by this thread, destroyed once.
        let _ = unsafe { DestroyWindow(self.0) };
    }
}

/// Handle window messages for up to `timeout_ms`, or until one arrives.
pub fn pump(timeout_ms: u32) {
    // SAFETY: plain message loop on this thread's queue.
    unsafe {
        MsgWaitForMultipleObjects(None, false, timeout_ms, QS_ALLINPUT);
        let mut msg = MSG::default();
        while PeekMessageW(&raw mut msg, None, 0, 0, PM_REMOVE).as_bool() {
            let _ = TranslateMessage(&raw const msg);
            DispatchMessageW(&raw const msg);
        }
    }
}

/// Buttons and text fields in the current Windows style.
///
/// A program normally asks for them in an embedded manifest. This borrows the
/// one in shell32.dll, which works for every toolchain without a build
/// script; without it the dialog only looks dated.
pub struct VisualStyles {
    cookie: usize,
    _context: Owned<HANDLE>,
}

impl VisualStyles {
    pub fn enable() -> Option<Self> {
        use windows::Win32::System::ApplicationInstallationAndServicing::{
            ActivateActCtx, CreateActCtxW, ACTCTXW,
        };
        use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
        use windows::Win32::UI::Controls::{
            InitCommonControlsEx, ICC_STANDARD_CLASSES, INITCOMMONCONTROLSEX,
        };

        const ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID: u32 = 0x4;
        const ACTCTX_FLAG_RESOURCE_NAME_VALID: u32 = 0x8;
        const MANIFEST: usize = 124;

        let mut directory = [0_u16; 260];
        // SAFETY: valid buffer; the strings outlive the calls that use them.
        unsafe {
            if GetSystemDirectoryW(Some(&mut directory)) == 0 {
                return None;
            }
            let request = ACTCTXW {
                cbSize: u32::try_from(size_of::<ACTCTXW>()).unwrap_or(0),
                dwFlags: ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID
                    | ACTCTX_FLAG_RESOURCE_NAME_VALID,
                lpSource: w!("shell32.dll"),
                lpAssemblyDirectory: PCWSTR(directory.as_ptr()),
                lpResourceName: PCWSTR(std::ptr::without_provenance(
                    MANIFEST,
                )),
                ..Default::default()
            };
            let context = CreateActCtxW(&raw const request).ok()?;
            let mut cookie = 0;
            ActivateActCtx(Some(context), &raw mut cookie).ok()?;
            let classes = INITCOMMONCONTROLSEX {
                dwSize: u32::try_from(size_of::<INITCOMMONCONTROLSEX>())
                    .unwrap_or(0),
                dwICC: ICC_STANDARD_CLASSES,
            };
            let _ = InitCommonControlsEx(&raw const classes);
            Some(Self {
                cookie,
                _context: Owned::new(context),
            })
        }
    }
}

impl Drop for VisualStyles {
    fn drop(&mut self) {
        // SAFETY: the cookie of this thread's activation, used once.
        let _ = unsafe {
            windows::Win32::System::ApplicationInstallationAndServicing::DeactivateActCtx(0, self.cookie)
        };
    }
}

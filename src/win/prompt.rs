//! The password dialog, used unless a pinentry program is configured.
//!
//! A plain Win32 dialog rather than a PowerShell or WPF one: the secret never
//! passes through another process, a command line or a garbage-collected
//! string.

use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::EM_SETLIMITTEXT;
use windows::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows::Win32::UI::WindowsAndMessaging::{
    DialogBoxIndirectParamW, EndDialog, GetDlgItem, GetWindowLongPtrW,
    GetWindowTextW, SendMessageW, SetWindowLongPtrW, SetWindowTextW,
    BS_DEFPUSHBUTTON, BS_PUSHBUTTON, DLGTEMPLATE, DS_CENTER, DS_MODALFRAME,
    DS_SETFONT, DS_SETFOREGROUND, ES_AUTOHSCROLL, ES_PASSWORD, GWLP_USERDATA,
    IDCANCEL, IDOK, WINDOW_EX_STYLE, WINDOW_STYLE, WM_COMMAND, WM_INITDIALOG,
    WS_CAPTION, WS_CHILD, WS_EX_CLIENTEDGE, WS_EX_TOPMOST, WS_POPUP,
    WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
};
use zeroize::Zeroizing;

const TITLE: PCWSTR = w!("bitwarden-use");
/// In UTF-16 units. At most three bytes each in UTF-8, so the result always
/// fits in a locked buffer.
const MAX_LEN: usize = 1024;

const EDIT: u16 = 100;

struct State {
    entered: Option<crate::locked::Vec>,
}

/// Ask for a secret. `None` when the user cancels.
pub fn ask(
    label: &str,
    description: &str,
    error: Option<&str>,
) -> anyhow::Result<Option<crate::locked::Password>> {
    super::ui::ensure_desktop()?;
    let template = template(label, description, error);
    super::ui::on_ui_thread(|| {
        let _styles = super::ui::VisualStyles::enable();
        let mut state = State { entered: None };
        // SAFETY: the template is DWORD-aligned and, like `state`, outlives
        // this modal call.
        let result = unsafe {
            DialogBoxIndirectParamW(
                Some(HINSTANCE::from(GetModuleHandleW(None)?)),
                template.as_ptr().cast::<DLGTEMPLATE>(),
                None,
                Some(dialog_proc),
                LPARAM(isize::from_ne_bytes(
                    (&raw mut state).expose_provenance().to_ne_bytes(),
                )),
            )
        };
        if result <= 0 {
            return Err(anyhow::Error::new(
                windows::core::Error::from_thread(),
            )
            .context("couldn't show the password prompt"));
        }
        Ok(state.entered.take().map(crate::locked::Password::new))
    })
}

unsafe extern "system" fn dialog_proc(
    dialog: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    match message {
        WM_INITDIALOG => {
            SetWindowLongPtrW(dialog, GWLP_USERDATA, lparam.0);
            if let Ok(edit) = GetDlgItem(Some(dialog), EDIT.into()) {
                SendMessageW(
                    edit,
                    EM_SETLIMITTEXT,
                    Some(WPARAM(MAX_LEN)),
                    None,
                );
                super::ui::bring_to_front(dialog);
                let _ = SetFocus(Some(edit));
            }
            // zero: the focus is already where it should be
            0
        }
        WM_COMMAND => {
            let id = i32::try_from(wparam.0 & 0xffff).unwrap_or(0);
            if id == IDOK.0 {
                let state = std::ptr::with_exposed_provenance_mut::<State>(
                    usize::from_ne_bytes(
                        GetWindowLongPtrW(dialog, GWLP_USERDATA)
                            .to_ne_bytes(),
                    ),
                );
                if let Some(state) = state.as_mut() {
                    state.entered =
                        GetDlgItem(Some(dialog), EDIT.into()).ok().map(take);
                }
            } else if id != IDCANCEL.0 {
                return 0;
            }
            let _ = EndDialog(dialog, 1);
            1
        }
        _ => 0,
    }
}

/// Move the text of `edit` into locked memory.
fn take(edit: HWND) -> crate::locked::Vec {
    let mut text = Zeroizing::new([0_u16; MAX_LEN + 1]);
    // SAFETY: our own control and a buffer whose length the call is given.
    let len = unsafe { GetWindowTextW(edit, &mut *text) };
    let len = usize::try_from(len).unwrap_or(0);
    let secret = utf8(&text[..len]);
    // overwrite the control's own copy
    text[..len].fill(u16::from(b' '));
    // SAFETY: NUL-terminated: the buffer is one longer than the text can be.
    unsafe {
        let _ = SetWindowTextW(edit, PCWSTR(text.as_ptr()));
        let _ = SetWindowTextW(edit, w!(""));
    }
    secret
}

fn utf8(text: &[u16]) -> crate::locked::Vec {
    let mut out = crate::locked::Vec::new();
    for c in char::decode_utf16(text.iter().copied()) {
        let mut buf = Zeroizing::new([0_u8; 4]);
        let c = c.unwrap_or(char::REPLACEMENT_CHARACTER);
        out.extend(c.encode_utf8(&mut *buf).bytes());
    }
    out
}

/// A dialog template in memory, so that no resource compiler is needed.
/// Positions are in dialog units, which follow the font and screen scaling.
fn template(
    label: &str,
    description: &str,
    error: Option<&str>,
) -> std::vec::Vec<u32> {
    const BUTTON: u16 = 0x80;
    const EDIT_CLASS: u16 = 0x81;
    const STATIC: u16 = 0x82;
    const WIDTH: i16 = 230;
    const MARGIN: i16 = 10;
    const INNER: i16 = WIDTH - 2 * MARGIN;

    // roughly how many lines the text wraps to; at least one
    let height = |text: &str| {
        let lines: usize = text
            .lines()
            .map(|line| line.chars().count().div_ceil(48).max(1))
            .sum();
        8 * i16::try_from(lines.clamp(1, 6)).unwrap_or(6)
    };

    let mut t = Template::default();
    let mut y = MARGIN;
    let text = WS_CHILD | WS_VISIBLE;
    if let Some(error) = error {
        t.item(
            STATIC,
            0xffff,
            text,
            [MARGIN, y, INNER, height(error)],
            error,
        );
        y += height(error) + 6;
    }
    t.item(
        STATIC,
        0xffff,
        text,
        [MARGIN, y, INNER, height(description)],
        description,
    );
    y += height(description) + 8;
    // right before the field, so that screen readers use it as its name
    t.item(STATIC, 0xffff, text, [MARGIN, y, INNER, 8], label);
    y += 10;
    t.item(
        EDIT_CLASS,
        EDIT,
        text | WS_TABSTOP | style(ES_PASSWORD | ES_AUTOHSCROLL),
        [MARGIN, y, INNER, 14],
        "",
    );
    y += 14 + 10;
    let id = |id: i32| u16::try_from(id).unwrap_or(0);
    t.item(
        BUTTON,
        id(IDOK.0),
        text | WS_TABSTOP | style(BS_DEFPUSHBUTTON),
        [WIDTH - MARGIN - 104, y, 50, 14],
        "OK",
    );
    t.item(
        BUTTON,
        id(IDCANCEL.0),
        text | WS_TABSTOP | style(BS_PUSHBUTTON),
        [WIDTH - MARGIN - 50, y, 50, 14],
        "Cancel",
    );
    y += 14 + MARGIN;
    t.finish(WIDTH, y)
}

#[derive(Default)]
struct Template {
    items: std::vec::Vec<u16>,
    count: u16,
}

impl Template {
    fn item(
        &mut self,
        class: u16,
        id: u16,
        style: WINDOW_STYLE,
        rect: [i16; 4],
        text: &str,
    ) {
        let extended = if id == EDIT {
            WS_EX_CLIENTEDGE
        } else {
            WINDOW_EX_STYLE(0)
        };
        align(&mut self.items);
        dword(&mut self.items, style.0);
        dword(&mut self.items, extended.0);
        self.items.extend(rect.map(word));
        self.items.extend([id, 0xffff, class]);
        // "&" would underline the next letter instead of being shown
        self.items.extend(super::wide(text.replace('&', "&&")));
        self.items.push(0); // no creation data
        self.count += 1;
    }

    fn finish(self, width: i16, height: i16) -> std::vec::Vec<u32> {
        let style = WS_POPUP
            | WS_CAPTION
            | WS_SYSMENU
            | style(
                DS_MODALFRAME | DS_CENTER | DS_SETFONT | DS_SETFOREGROUND,
            );
        let mut t = std::vec::Vec::new();
        dword(&mut t, style.0);
        dword(&mut t, WS_EX_TOPMOST.0);
        t.push(self.count);
        t.extend([0, 0, width, height].map(word));
        // no menu, the standard dialog class
        t.extend([0, 0]);
        // SAFETY: a literal.
        t.extend(unsafe { TITLE.as_wide() });
        t.push(0);
        t.push(9);
        t.extend(super::wide("Segoe UI"));
        align(&mut t);
        // the header is now a whole number of DWORDs, so the alignment of
        // the items within their own buffer holds here too
        t.extend(self.items);
        align(&mut t);
        t.chunks_exact(2)
            .map(|pair| u32::from(pair[0]) | (u32::from(pair[1]) << 16))
            .collect()
    }
}

fn style(bits: i32) -> WINDOW_STYLE {
    WINDOW_STYLE(u32::from_ne_bytes(bits.to_ne_bytes()))
}

fn word(value: i16) -> u16 {
    u16::from_ne_bytes(value.to_ne_bytes())
}

fn align(words: &mut std::vec::Vec<u16>) {
    if words.len() % 2 == 1 {
        words.push(0);
    }
}

fn dword(words: &mut std::vec::Vec<u16>, value: u32) {
    let [a, b, c, d] = value.to_le_bytes();
    words.extend([u16::from_le_bytes([a, b]), u16::from_le_bytes([c, d])]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::UI::WindowsAndMessaging::{
        FindWindowW, GetForegroundWindow, PostMessageW,
    };

    #[test]
    fn secrets_become_utf8() {
        for text in ["", "hunter2", "pä$$ wörd", "密码 🔑"] {
            let wide: std::vec::Vec<u16> = text.encode_utf16().collect();
            assert_eq!(utf8(&wide).data(), text.as_bytes());
        }
        // the longest input still fits: "ༀ" takes three bytes
        assert_eq!(utf8(&[0x0f00; MAX_LEN]).data().len(), 3 * MAX_LEN);
    }

    /// Opens real windows and takes the keyboard focus for a moment.
    #[test]
    #[ignore = "opens a window"]
    fn dialog_returns_what_was_entered() {
        fn answer(text: Option<PCWSTR>) {
            // SAFETY: only touches the dialog this test opened.
            unsafe {
                let dialog = loop {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    if let Ok(dialog) = FindWindowW(None, TITLE) {
                        break dialog;
                    }
                };
                std::thread::sleep(std::time::Duration::from_millis(500));
                assert_eq!(GetForegroundWindow(), dialog, "not in front");
                let mut button = IDCANCEL;
                if let Some(text) = text {
                    let edit = GetDlgItem(Some(dialog), EDIT.into()).unwrap();
                    SetWindowTextW(edit, text).unwrap();
                    button = IDOK;
                }
                PostMessageW(
                    Some(dialog),
                    WM_COMMAND,
                    WPARAM(usize::try_from(button.0).unwrap()),
                    LPARAM(0),
                )
                .unwrap();
            }
        }

        std::thread::scope(|scope| {
            scope.spawn(|| answer(Some(w!("pä$$ 🔑"))));
            let entered = ask(
                "Master Password",
                "Unlock your Bitwarden vault (bitwarden-use)",
                Some("Incorrect password. Try again. (attempt 2/3)"),
            )
            .unwrap()
            .unwrap();
            assert_eq!(entered.password(), "pä$$ 🔑".as_bytes());
        });
        std::thread::scope(|scope| {
            scope.spawn(|| answer(None));
            assert!(ask("Code", "Cancel me", None).unwrap().is_none());
        });
    }
}
